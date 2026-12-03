/*
 * kernel32 / ntdll: memory, heap, time, system information, NLS, strings, console, misc.
 */
#include "titania.h"
#include "codepage.h"
#include "fingerprint.h"
#include <emmintrin.h>
#include <vector>
#include <string>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <termios.h>
#include <sys/mman.h>
#include <sys/sysinfo.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/personality.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <cpuid.h>
#include <wctype.h>
#include <ctype.h>
#include <strings.h>
#include <malloc.h>
#include <sys/time.h>

/* ------------------------------------------------------------------ last error */

static WINAPI DWORD tt_GetLastError(void) { return tt_get_last_error(); }
static WINAPI void tt_SetLastError(DWORD e) { tt_set_last_error(e); }
static WINAPI void tt_RestoreLastError(DWORD e) { tt_set_last_error(e); }
/* error modes only control which dialogs Windows shows; Titania shows none, but the values round-trip */
static UINT process_error_mode;
static thread_local DWORD thread_error_mode;
static WINAPI UINT tt_SetErrorMode(UINT m) { UINT o = process_error_mode; process_error_mode = m; return o; }
static WINAPI UINT tt_GetErrorMode(void) { return process_error_mode; }
static WINAPI DWORD tt_GetThreadErrorMode(void) { return thread_error_mode; }
static WINAPI BOOL tt_SetThreadErrorMode(DWORD m, DWORD *old)
{
    if (m & ~0x8003u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* FAILCRITICALERRORS | NOGPFAULTERRORBOX | NOOPENFILEERRORBOX */
    if (old) *old = thread_error_mode;
    thread_error_mode = m;
    return TRUE;
}
/* NTSTATUS -> Win32 error for the statuses Titania and applications produce; Windows answers
 * ERROR_MR_MID_NOT_FOUND (317) for unmapped codes. FACILITY_NTWIN32 statuses carry the error itself. */
static WINAPI DWORD tt_RtlNtStatusToDosError(NTSTATUS s)
{
    if (tt_thread_has_teb()) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = s;   /* TEB LastStatusValue (RtlGetLastNtStatus) */
    static const struct { DWORD st; WORD err; } map[] = {
        { 0x00000103, 997 },  /* PENDING -> IO_PENDING */
        { 0x80000002, 998 },  /* DATATYPE_MISALIGNMENT -> NOACCESS */
        { 0x80000005, 234 },  /* BUFFER_OVERFLOW -> MORE_DATA */
        { 0x80000006, 18 },   /* NO_MORE_FILES */
        { 0x80000011, 170 },  /* DEVICE_BUSY -> BUSY */
        { 0x8000001A, 259 },  /* NO_MORE_ENTRIES -> NO_MORE_ITEMS */
        { 0xC0000001, 31 },   /* UNSUCCESSFUL -> GEN_FAILURE */
        { 0xC0000002, 1 },    /* NOT_IMPLEMENTED -> INVALID_FUNCTION */
        { 0xC0000003, 87 },   /* INVALID_INFO_CLASS -> INVALID_PARAMETER */
        { 0xC0000004, 24 },   /* INFO_LENGTH_MISMATCH -> BAD_LENGTH */
        { 0xC0000005, 998 },  /* ACCESS_VIOLATION -> NOACCESS */
        { 0xC0000008, 6 },    /* INVALID_HANDLE */
        { 0xC000000B, 87 }, /* INVALID_CID -> INVALID_PARAMETER */
        { 0xC000000D, 87 },   /* INVALID_PARAMETER */
        { 0xC000000E, 2 },    /* NO_SUCH_DEVICE -> FILE_NOT_FOUND */
        { 0xC000000F, 2 },    /* NO_SUCH_FILE -> FILE_NOT_FOUND */
        { 0xC0000010, 1 },    /* INVALID_DEVICE_REQUEST -> INVALID_FUNCTION */
        { 0xC0000011, 38 },   /* END_OF_FILE -> HANDLE_EOF */
        { 0xC0000017, 8 },    /* NO_MEMORY -> NOT_ENOUGH_MEMORY */
        { 0xC0000018, 487 }, /* CONFLICTING_ADDRESSES -> INVALID_ADDRESS */
        { 0xC0000019, 487 }, /* NOT_MAPPED_VIEW -> INVALID_ADDRESS */
        { 0xC000001A, 87 }, /* UNABLE_TO_FREE_VM -> INVALID_PARAMETER */
        { 0xC000001F, 5 }, /* INVALID_VIEW_SIZE -> ACCESS_DENIED */
        { 0xC0000022, 5 },    /* ACCESS_DENIED */
        { 0xC0000023, 122 },  /* BUFFER_TOO_SMALL -> INSUFFICIENT_BUFFER */
        { 0xC0000024, 6 },    /* OBJECT_TYPE_MISMATCH -> INVALID_HANDLE */
        { 0xC000002A, 158 }, /* NOT_LOCKED */
        { 0xC000002D, 487 }, /* NOT_COMMITTED -> INVALID_ADDRESS */
        { 0xC0000033, 123 },  /* OBJECT_NAME_INVALID -> INVALID_NAME */
        { 0xC0000034, 2 },    /* OBJECT_NAME_NOT_FOUND -> FILE_NOT_FOUND */
        { 0xC0000035, 183 },  /* OBJECT_NAME_COLLISION -> ALREADY_EXISTS */
        { 0xC0000039, 161 },  /* OBJECT_PATH_INVALID -> BAD_PATHNAME */
        { 0xC000003A, 3 },    /* OBJECT_PATH_NOT_FOUND -> PATH_NOT_FOUND */
        { 0xC000003B, 161 },  /* OBJECT_PATH_SYNTAX_BAD -> BAD_PATHNAME */
        { 0xC0000040, 8 }, /* SECTION_TOO_BIG -> NOT_ENOUGH_MEMORY */
        { 0xC0000043, 32 },   /* SHARING_VIOLATION */
        { 0xC0000044, 1816 }, /* QUOTA_EXCEEDED -> NOT_ENOUGH_QUOTA */
        { 0xC0000045, 87 }, /* INVALID_PAGE_PROTECTION -> INVALID_PARAMETER */
        { 0xC0000046, 288 },  /* MUTANT_NOT_OWNED -> NOT_OWNER */
        { 0xC0000047, 298 },  /* SEMAPHORE_LIMIT_EXCEEDED -> TOO_MANY_POSTS */
        { 0xC000004E, 87 }, /* SECTION_PROTECTION -> INVALID_PARAMETER */
        { 0xC0000054, 33 },   /* FILE_LOCK_CONFLICT -> LOCK_VIOLATION */
        { 0xC0000055, 33 },   /* LOCK_NOT_GRANTED -> LOCK_VIOLATION */
        { 0xC0000056, 5 },    /* DELETE_PENDING -> ACCESS_DENIED */
        { 0xC000005F, 1312 }, /* NO_SUCH_LOGON_SESSION */
        { 0xC0000061, 1314 }, /* PRIVILEGE_NOT_HELD */
        { 0xC000006D, 1326 }, /* LOGON_FAILURE */
        { 0xC0000073, 1332 }, /* NONE_MAPPED */
        { 0xC000007E, 158 },  /* RANGE_NOT_LOCKED -> NOT_LOCKED */
        { 0xC000007F, 112 },  /* DISK_FULL */
        { 0xC000009A, 1450 }, /* INSUFFICIENT_RESOURCES -> NO_SYSTEM_RESOURCES */
        { 0xC000009D, 1167 }, /* DEVICE_NOT_CONNECTED */
        { 0xC00000A1, 1453 }, /* WORKING_SET_QUOTA */
        { 0xC00000AE, 231 },  /* PIPE_BUSY */
        { 0xC00000B0, 233 },  /* PIPE_DISCONNECTED */
        { 0xC00000B1, 232 },  /* PIPE_CLOSING -> NO_DATA */
        { 0xC00000B2, 535 },  /* PIPE_CONNECTED */
        { 0xC00000B3, 536 },  /* PIPE_LISTENING */
        { 0xC00000B4, 1 },    /* INVALID_READ_MODE -> INVALID_FUNCTION */
        { 0xC00000B5, 121 },  /* IO_TIMEOUT -> SEM_TIMEOUT */
        { 0xC00000BA, 5 },    /* FILE_IS_A_DIRECTORY -> ACCESS_DENIED */
        { 0xC00000BB, 50 },   /* NOT_SUPPORTED */
        { 0xC00000CC, 67 },   /* BAD_NETWORK_NAME */
        { 0xC00000D4, 17 },   /* NOT_SAME_DEVICE */
        { 0xC00000D9, 232 },  /* PIPE_EMPTY -> NO_DATA */
        { 0xC00000EF, 87 }, /* INVALID_PARAMETER_1 */
        { 0xC00000F0, 87 }, /* INVALID_PARAMETER_2 */
        { 0xC00000F1, 87 }, /* INVALID_PARAMETER_3 */
        { 0xC00000F2, 87 }, /* INVALID_PARAMETER_4 */
        { 0xC00000F3, 87 }, /* INVALID_PARAMETER_5 */
        { 0xC00000F4, 87 }, /* INVALID_PARAMETER_6 */
        { 0xC00000F5, 87 }, /* INVALID_PARAMETER_7 */
        { 0xC00000F6, 87 }, /* INVALID_PARAMETER_8 */
        { 0xC00000FD, 1001 }, /* STACK_OVERFLOW */
        { 0xC0000101, 145 },  /* DIRECTORY_NOT_EMPTY -> DIR_NOT_EMPTY */
        { 0xC0000103, 267 },  /* NOT_A_DIRECTORY -> DIRECTORY */
        { 0xC000011E, 1006 }, /* MAPPED_FILE_SIZE_ZERO -> FILE_INVALID */
        { 0xC0000120, 995 },  /* CANCELLED -> OPERATION_ABORTED */
        { 0xC0000121, 5 },    /* CANNOT_DELETE -> ACCESS_DENIED */
        { 0xC0000135, 126 },  /* DLL_NOT_FOUND -> MOD_NOT_FOUND */
        { 0xC0000139, 127 },  /* ENTRYPOINT_NOT_FOUND -> PROC_NOT_FOUND */
        { 0xC0000141, 487 }, /* INVALID_ADDRESS */
        { 0xC000014B, 109 },  /* PIPE_BROKEN -> BROKEN_PIPE */
        { 0xC0000184, 31 },   /* INVALID_DEVICE_STATE -> GEN_FAILURE */
        { 0xC0000194, 1131 }, /* POSSIBLE_DEADLOCK */
        { 0xC000020A, 52 },   /* ADDRESS_ALREADY_EXISTS -> DUP_NAME */
        { 0xC000020C, 64 },   /* CONNECTION_DISCONNECTED -> NETNAME_DELETED */
        { 0xC000020D, 64 },   /* CONNECTION_RESET -> NETNAME_DELETED */
        { 0xC0000220, 1132 }, /* MAPPED_ALIGNMENT */
        { 0xC0000225, 1168 }, /* NOT_FOUND */
        { 0xC0000236, 1225 }, /* CONNECTION_REFUSED */
        { 0xC000023A, 1229 }, /* CONNECTION_INVALID */
        { 0xC000023C, 1231 }, /* NETWORK_UNREACHABLE */
        { 0xC000023D, 1232 }, /* HOST_UNREACHABLE */
        { 0xC0000241, 1236 }, /* CONNECTION_ABORTED */
    };
    DWORD u = (DWORD)s;
    if (!u) return 0;
    if ((u & 0xFFFF0000) == 0xC0070000 || (u & 0xFFFF0000) == 0x80070000) return u & 0xFFFF;   /* FACILITY_NTWIN32 / HRESULT_FROM_WIN32 */
    size_t lo = 0, hi = sizeof map / sizeof *map;
    while (lo < hi) { size_t m = (lo + hi) / 2; if (map[m].st == u) return map[m].err; if (map[m].st < u) lo = m + 1; else hi = m; }
    return 317;   /* ERROR_MR_MID_NOT_FOUND */
}

/* ------------------------------------------------------------------ virtual memory */

typedef struct { uint8_t *base, *alloc_base; size_t size; DWORD prot, type, alloc_prot, state; } region;
static region *regions; static int nregions, capregions;
static pthread_mutex_t mem_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t mem_owner;   /* atomic: who holds mem_lock (the fault handlers must not wait for their own thread) */
static inline void mem_lock_enter(void) { tt_nosuspend_enter(); pthread_mutex_lock(&mem_lock); __atomic_store_n(&mem_owner, pthread_self(), __ATOMIC_RELAXED); }
static inline void mem_lock_leave(void) { __atomic_store_n(&mem_owner, (pthread_t)0, __ATOMIC_RELAXED); pthread_mutex_unlock(&mem_lock); tt_nosuspend_leave(); }
static int vm_guards;         /* atomic, stays set: PAGE_GUARD was used, the fault handlers ask tt_vm_fault */
/* the VM generation other processes see (WriteProcessMemory's cache of our writable ranges, kernel32_ext.cpp): a shared
 * page made when a process first asks (tt_vm_gen_fd, through the broker), bumped after every change that may take
 * access away (VirtualFree, VirtualProtect, a commit over committed pages, an unmap) */
static uint64_t *vm_gen_page;   /* atomic */
static int vm_gen_memfd = -1;
static inline void vm_changed(void) { if (uint64_t *g = __atomic_load_n(&vm_gen_page, __ATOMIC_ACQUIRE)) __atomic_add_fetch(g, 1, __ATOMIC_RELEASE); }
struct vm_change { vm_change() = default; vm_change(const vm_change &) = delete; ~vm_change() { vm_changed(); } };
int tt_vm_gen_fd(void)
{
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&l);
    if (vm_gen_memfd < 0) {
        int fd = (int)syscall(SYS_memfd_create, "titania-vmgen", 1u /* MFD_CLOEXEC */ | 2u /* MFD_ALLOW_SEALING */);
        void *p = MAP_FAILED;
        if (fd >= 0 && !ftruncate(fd, 4096)) p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) {
            fcntl(fd, 1033 /* F_ADD_SEALS */, 2 | 4 | 1 /* F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL */);
            __atomic_store_n(&vm_gen_page, (uint64_t *)p, __ATOMIC_RELEASE);
            vm_gen_memfd = fd;
        } else if (fd >= 0) close(fd);
    }
    int r = vm_gen_memfd;
    pthread_mutex_unlock(&l);
    return r;
}

#define MEM_COMMIT  0x1000
#define MEM_RESERVE 0x2000
#define MEM_DECOMMIT 0x4000
#define MEM_RELEASE 0x8000
#define MEM_FREE    0x10000
#define MEM_PRIVATE 0x20000
#define MEM_MAPPED  0x40000
#define MEM_RESET   0x80000
#define MEM_TOP_DOWN 0x100000
#define MEM_IMAGE   0x1000000
#define MEM_LARGE_PAGES 0x20000000

static int win_to_prot(DWORD p)
{
    /* PAGE_GUARD: no access until the first touch has been reported (tt_vm_fault lifts it) */
    if (p & 0x100) { __atomic_store_n(&vm_guards, 1, __ATOMIC_RELAXED); return PROT_NONE; }
    switch (p & 0xFF) {
    case 0x01: return PROT_NONE;
    case 0x02: return PROT_READ;
    case 0x04: case 0x08: return PROT_READ | PROT_WRITE;
    case 0x10: return PROT_EXEC;
    case 0x20: return PROT_READ | PROT_EXEC;
    case 0x40: case 0x80: return PROT_READ | PROT_WRITE | PROT_EXEC;
    default: return PROT_READ | PROT_WRITE;
    }
}

static void region_insert(region r)
{
    if (nregions == capregions) { capregions = capregions ? capregions * 2 : 256; regions = ((region*)realloc(regions, sizeof(region) * capregions)); }
    int i = nregions;
    while (i > 0 && regions[i - 1].base > r.base) { regions[i] = regions[i - 1]; i--; }
    regions[i] = r; nregions++;
}
static int region_find(const void *a)
{
    int lo = 0, hi = nregions - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if ((const uint8_t *)a < regions[mid].base) hi = mid - 1;
        else if ((const uint8_t *)a >= regions[mid].base + regions[mid].size) lo = mid + 1;
        else return mid;
    }
    return -1;
}

/* set the protection (and the state, unless 0) of [a, a+len) across however many regions it
 * covers: overlapping regions are split at the edges, each piece keeps its allocation */
static void region_set(uint8_t *a, size_t len, DWORD prot, DWORD state)
{
    uint8_t *end = a + len;
    /* in batches (bug: a range over more than 21 regions, as guard pages and protection changes leave them, kept
     * the old attributes in the table from the 22nd on) */
    for (bool more = true; more && a < end; ) {
        region add[64]; int nadd = 0;
        more = false;
        for (int i = 0; i < nregions; ) {
            region r = regions[i];
            uint8_t *rb = r.base, *re = r.base + r.size;
            if (re <= a || rb >= end) { i++; continue; }
            if (nadd + 3 > 64) { more = true; a = rb; break; }   /* regions are sorted: the rest starts here */
            memmove(&regions[i], &regions[i + 1], sizeof(region) * (nregions - i - 1)); nregions--;
            if (rb < a) add[nadd++] = (region){ rb, r.alloc_base, (size_t)(a - rb), r.prot, r.type, r.alloc_prot, r.state };
            uint8_t *ob = rb > a ? rb : a, *oe = re < end ? re : end;
            add[nadd++] = (region){ ob, r.alloc_base, (size_t)(oe - ob), prot, r.type, r.alloc_prot, state ? state : r.state };
            if (re > end) add[nadd++] = (region){ end, r.alloc_base, (size_t)(re - end), r.prot, r.type, r.alloc_prot, r.state };
        }
        for (int k = 0; k < nadd; k++) region_insert(add[k]);
    }
}

/* [a, a+len) lies inside the allocation of region i (which holds a), all of it committed if asked. The ranges
 * VirtualAlloc(MEM_COMMIT), VirtualFree(MEM_DECOMMIT) and VirtualProtect work on may not leave their allocation.
 * Bug: they were applied to whatever followed: a decommit that ran past its allocation replaced the neighbours'
 * pages (other allocations, host memory), a commit or VirtualProtect made the address space behind it accessible. */
static bool range_in_allocation(int i, uint8_t *a, size_t len, bool committed)
{
    uint8_t *end = a + len, *ab = regions[i].alloc_base, *cur = a;
    if (end < a) return false;
    for (int k = i; k < nregions && cur < end; k++) {
        if (regions[k].alloc_base != ab || regions[k].base > cur) return false;
        if (committed && regions[k].state != MEM_COMMIT) return false;
        cur = regions[k].base + regions[k].size;
    }
    return cur >= end;
}
/* PAGE_GUARD on memory that has no region: blocks of the heap (glibc's), thread and fiber stacks, whatever the
 * host mapped. VirtualProtect notes the range and the protection behind the guard here (mem_lock), so that the
 * first touch lifts it like any other guard page. Bug: such pages were made inaccessible and stayed so (no
 * region to take the guard from): every later access was an access violation, also malloc's own in the page. */
struct host_guard { uintptr_t lo, hi; DWORD prot; };
static host_guard hguard[128]; static int nhguard;
static uintptr_t hguard_lifted[4]; static unsigned hguard_nlifted;   /* pages whose guard a fault took off last: a second thread's fault there is retried */
static int hguard_find(uintptr_t a)
{
    for (int k = 0; k < nhguard; k++) if (a >= hguard[k].lo && a < hguard[k].hi) return k;
    return -1;
}
/* [a, e) is no longer guarded (the pages are the caller's business) */
static void hguard_remove_locked(uintptr_t a, uintptr_t e)
{
    for (int k = 0; k < nhguard; k++) {
        host_guard g = hguard[k];
        if (g.hi <= a || g.lo >= e) continue;
        if (g.lo < a && e < g.hi) {
            hguard[k].hi = a;
            if (nhguard < (int)(sizeof hguard / sizeof hguard[0])) hguard[nhguard++] = (host_guard){ e, g.hi, g.prot };
            else mprotect((void *)e, g.hi - e, win_to_prot(g.prot));   /* no room to remember the rest: its guard is given up, not left in place */
        } else if (g.lo < a) hguard[k].hi = a;
        else if (e < g.hi) hguard[k].lo = e;
        else { hguard[k] = hguard[--nhguard]; k--; }
    }
}
/* PAGE_GUARD (mem_lock held): the page at a is a guard page: the guard is lifted (one page, as on Windows) */
static bool guard_consume_locked(uintptr_t a)
{
    int i = region_find((void *)a);
    if (i < 0) {
        int k = hguard_find(a);
        if (k < 0) return false;
        uintptr_t page = a & ~(uintptr_t)0xFFF;
        mprotect((void *)page, 4096, win_to_prot(hguard[k].prot));
        hguard_remove_locked(page, page + 4096);
        hguard_lifted[hguard_nlifted++ % 4] = page;
        return true;
    }
    if (regions[i].state != MEM_COMMIT || !(regions[i].prot & 0x100)) return false;
    uint8_t *page = (uint8_t *)(a & ~(uintptr_t)0xFFF);
    DWORD np = regions[i].prot & ~0x100u;
    mprotect(page, 4096, win_to_prot(np));
    region_set(page, 4096, np, 0);
    return true;
}
/* a probe that Windows makes in kernel mode or under an exception handler (IsBadReadPtr & co.) found addr
 * inaccessible: if that is a guard page, the probe has used the guard up, as on Windows, and still fails */
bool tt_vm_guard_consume(const void *addr)
{
    if (!__atomic_load_n(&vm_guards, __ATOMIC_RELAXED)) return false;
    mem_lock_enter();
    bool r = guard_consume_locked((uintptr_t)addr);
    mem_lock_leave();
    return r;
}
/* The end of a thread's stack. Windows raises STATUS_STACK_OVERFLOW when a thread reaches the last pages of its
 * stack, while there is still room to handle it (once: _resetstkoflw re-arms it). Here the last 64 KiB of a
 * thread stack are set aside (StackLimit lies above them): no access from 8 KiB up, the zone. A fault in it
 * from the program's code opens it and is reported as the overflow; the handlers run in the zone. Below it is
 * glibc's guard: fatal.
 *
 * The runtime's own code reaches the zone first whenever the program calls an API at each level of its
 * recursion (the callee's frames are the deepest). Bug: that opened the zone silently, no overflow was ever
 * reported and the thread ran into glibc's guard (SIGSEGV). Now such a touch opens only what the runtime needs
 * (from the touched page up; the rest stays armed), and the overflow is raised when the call returns to the
 * program: the fault handler replaces the return address into the program's code (found by walking the
 * runtime's frames) with an address that cannot be executed, and the fault there is the STATUS_STACK_OVERFLOW,
 * at the real return address with the call's results intact. Should the program touch the armed rest before,
 * the overflow is raised there and the return address put back. */
static bool vm_touches_pool(uintptr_t a, uintptr_t e);
#define STACK_ZONE_OFF 0x2000
#define STACK_ZONE_SIZE 0xE000
static uintptr_t so_magic;   /* atomic: a page without access; a return to it is the pending overflow */
extern "C" uintptr_t tt_stack_overflow_magic(void) { return __atomic_load_n(&so_magic, __ATOMIC_RELAXED); }
void tt_stack_guard_arm(tt_thread *t, void *lo, size_t size)
{
    uint8_t *z = (uint8_t *)lo + STACK_ZONE_OFF;
    if (size < 0x40000 || ((uintptr_t)lo & 0xFFF)) return;
    /* only a stack the host mapped for this thread: the initial thread's "stack" reaches into reserved address space */
    if (vm_touches_pool((uintptr_t)lo, (uintptr_t)lo + 0x10000)) return;
    if ((uint8_t *)__builtin_frame_address(0) < (uint8_t *)lo + 0x20000 || (uint8_t *)__builtin_frame_address(0) >= (uint8_t *)lo + size) return;
    if (!__atomic_load_n(&so_magic, __ATOMIC_RELAXED)) {
        void *m = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        uintptr_t none = 0;
        if (m != MAP_FAILED && !__atomic_compare_exchange_n(&so_magic, &none, (uintptr_t)m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) munmap(m, 4096);
    }
    if (mprotect(z, STACK_ZONE_SIZE, PROT_NONE) == 0) { t->stack_guard = t->stack_zone = z; t->stack_guard_end = z + STACK_ZONE_SIZE; t->so_slot = NULL; }
}
/* The thread ends: its stack goes back to glibc, which hands it to the next thread, a host thread perhaps
 * (a driver's), that knows nothing of the zone. Bug: the zone stayed without access on such a stack, 56 KiB
 * above glibc's guard. The same for guard pages the program left on its stack (VirtualProtect). */
void tt_stack_guard_disarm(tt_thread *t)
{
    uint8_t *z = (uint8_t *)t->stack_zone;
    if (z) {
        mprotect(z, STACK_ZONE_SIZE, PROT_READ | PROT_WRITE);
        t->stack_guard = t->stack_zone = NULL; t->so_slot = NULL;
    }
    if (__atomic_load_n(&vm_guards, __ATOMIC_RELAXED) && t->stack_base && t->stack_limit) {
        uintptr_t lo = (uintptr_t)t->stack_limit - 0x10000, hi = (uintptr_t)t->stack_base;
        mem_lock_enter();
        for (int k = 0; k < nhguard; k++) {
            uintptr_t a = hguard[k].lo > lo ? hguard[k].lo : lo, e = hguard[k].hi < hi ? hguard[k].hi : hi;
            if (a >= e) continue;
            mprotect((void *)a, e - a, PROT_READ | PROT_WRITE);
            hguard_remove_locked(a, e);
            k = -1;   /* the table changed: from the start */
        }
        mem_lock_leave();
    }
}
/* _resetstkoflw: 1 when the guard is (again) in place; 0 while the stack pointer is still inside the zone */
int tt_stack_guard_reset(void)
{
    tt_thread *t = tt_current();
    if (!t || (t->stack_guard && (uint8_t *)t->stack_guard_end == (uint8_t *)t->stack_zone + STACK_ZONE_SIZE)) return 1;
    uint8_t *lim = (uint8_t *)t->stack_zone;
    if (!lim) return 1;   /* no zone on this stack */
    if ((uint8_t *)__builtin_frame_address(0) < lim + STACK_ZONE_SIZE + 0x1000) return 0;
    if (t->so_slot) {   /* an overflow still pending for a call's return: the fresh guard replaces it (the slot may lie in the zone) */
        if ((uint8_t *)t->so_slot > (uint8_t *)__builtin_frame_address(0) && *t->so_slot == (void *)tt_stack_overflow_magic()) *t->so_slot = t->so_ret;
        t->so_slot = NULL;
    }
    if (mprotect(lim, STACK_ZONE_SIZE, PROT_NONE) != 0) return 0;
    t->stack_guard = lim; t->stack_guard_end = lim + STACK_ZONE_SIZE;
    return 1;
}
/* The program's code touched the armed part of the zone (the fault handlers, after tt_vm_fault said 2), or it
 * is about to get the pending overflow: the whole zone opens, once. */
extern "C" bool tt_stack_zone_open(tt_thread *t)
{
    uint8_t *z = (uint8_t *)t->stack_guard, *e = (uint8_t *)t->stack_guard_end;
    if (t->so_slot) {   /* the overflow is reported here: not again when the runtime's call returns */
        if (*t->so_slot == (void *)tt_stack_overflow_magic()) *t->so_slot = t->so_ret;
        t->so_slot = NULL;
    }
    t->stack_guard = NULL;
    return !z || e <= z || mprotect(z, (size_t)(e - z), PROT_READ | PROT_WRITE) == 0;
}
/* The runtime's code (or a host library's) touched the armed part at addr: it opens from that page up. slot:
 * where the return address into the program's code lies (NULL: not found; then nothing is pending and the
 * part below stays armed for the next touch). */
extern "C" bool tt_stack_zone_host(tt_thread *t, void *addr, void **slot)
{
    uint8_t *page = (uint8_t *)((uintptr_t)addr & ~(uintptr_t)0xFFF), *e = (uint8_t *)t->stack_guard_end;
    uintptr_t magic = tt_stack_overflow_magic();
    if (page < (uint8_t *)t->stack_guard || page >= e || mprotect(page, (size_t)(e - page), PROT_READ | PROT_WRITE) != 0) return false;
    t->stack_guard_end = page;
    /* a call that was left another way (an unwind, longjmp): its slot is below this touch, below the return this
     * touch will take (a live one lies above every later call), or holds something else by now */
    if (t->so_slot && ((uint8_t *)t->so_slot < (uint8_t *)addr || (slot && slot > t->so_slot) || *t->so_slot != (void *)magic)) t->so_slot = NULL;
    if (slot && !t->so_slot && magic) { t->so_ret = *slot; t->so_addr = addr; t->so_slot = slot; *slot = (void *)magic; }
    if (!t->so_slot && page <= (uint8_t *)t->stack_guard) t->stack_guard = NULL;   /* all of it used up, by host code alone */
    return true;
}
/* A fault at the address tt_stack_overflow_magic: the call that touched the zone has returned to the program.
 * Returns where to (the overflow is raised there, *addr: the touch that caused it) and opens the zone; NULL:
 * nothing was pending. */
extern "C" void *tt_stack_zone_return(tt_thread *t, void **addr)
{
    if (!t || !t->so_slot) return NULL;
    void *ret = t->so_ret;
    *addr = t->so_addr;
    t->so_slot = NULL;
    tt_stack_zone_open(t);
    return ret;
}
/* From the fault handlers (seh.cpp, seh32.cpp), before anything else, for an access fault at addr (t: the
 * Windows thread, or NULL):
 *   1  a guard page: the guard is lifted. The program gets STATUS_GUARD_PAGE_VIOLATION; a fault-safe probe of
 *      the runtime (tt_peek_word & co.) reports failure; an access from the runtime's own code is retried.
 *   2  the armed zone at the end of the thread's stack, still closed: the caller opens it with
 *      tt_stack_zone_open (the program's code: STATUS_STACK_OVERFLOW) or tt_stack_zone_host (the runtime's)
 *   3  the page is accessible by now (another thread used the guard up first): the access is retried
 *   0  anything else */
extern "C" int tt_vm_fault(void *addr, tt_thread *t, int write)
{
    if (__atomic_load_n(&vm_guards, __ATOMIC_RELAXED) && __atomic_load_n(&mem_owner, __ATOMIC_RELAXED) != pthread_self()) {
        mem_lock_enter();
        bool g = guard_consume_locked((uintptr_t)addr), now_ok = false;
        if (!g) {   /* another thread took the guard off (its fault, VirtualProtect) between this fault and now */
            int i = region_find(addr);
            DWORD acc = i >= 0 && regions[i].state == MEM_COMMIT && !(regions[i].prot & 0x100) ? regions[i].prot & 0xFF : 0x01;
            now_ok = acc != 0x01 && (!write || acc == 0x04 || acc == 0x08 || acc == 0x40 || acc == 0x80);
            if (i < 0) for (uintptr_t p : hguard_lifted) if (p && p == ((uintptr_t)addr & ~(uintptr_t)0xFFF)) now_ok = true;
        }
        mem_lock_leave();
        if (g) return 1;
        if (now_ok) {   /* the access is retried; not forever, should the pages not be what the table says */
            static __thread uintptr_t last; static __thread int n;
            if (last != ((uintptr_t)addr | (uintptr_t)write)) { last = (uintptr_t)addr | (uintptr_t)write; n = 0; }
            if (++n <= 3) return 3;
        }
    }
    if (t && t->stack_guard && (uint8_t *)addr >= (uint8_t *)t->stack_guard && (uint8_t *)addr < (uint8_t *)t->stack_guard_end) return 2;
    return 0;
}

/* For the fault handlers and the x64 unwinder: the protection of the program's memory at addr (VirtualAlloc,
 * a view, an executable heap's segments), -1 when it is none of that. The positive test for "the program's
 * code" without a JIT table: Titania's thunk pools and host JITs (llvmpipe) are not in the table. -1 too when
 * this thread holds the table's lock (a fault inside VirtualAlloc & co.): that code is the runtime's. */
extern "C" int tt_vm_program_prot(const void *addr)
{
    if (__atomic_load_n(&mem_owner, __ATOMIC_RELAXED) == pthread_self()) return -1;
    mem_lock_enter();
    int i = region_find(addr);
    int prot = i >= 0 && regions[i].state == MEM_COMMIT ? (int)regions[i].prot : i >= 0 ? 0x01 : -1;
    mem_lock_leave();
    return prot;
}

/* the size of the mapped view that starts at p (all its pieces, VirtualProtect may have split it);
 * false when p is not the start of a view */
bool tt_memory_view_size(const void *p, size_t *size)
{
    mem_lock_enter();
    size_t total = 0; bool found = false;
    for (int k = 0; k < nregions; k++)
        if (regions[k].alloc_base == (const uint8_t *)p && regions[k].type == 0x40000 /* MEM_MAPPED */) {
            found = true;
            size_t e = (size_t)(regions[k].base + regions[k].size - (const uint8_t *)p);
            if (e > total) total = e;
        }
    mem_lock_leave();
    if (found) *size = total;
    return found;
}

/* cut [a, a+len) out of the table: overlapping regions keep only what lies outside */
static void region_carve(uint8_t *a, size_t len)
{
    uint8_t *end = a + len;
    region add[16]; int nadd = 0;
    for (int i = 0; i < nregions; ) {
        region r = regions[i];
        uint8_t *rb = r.base, *re = r.base + r.size;
        if (re <= a || rb >= end) { i++; continue; }
        if (nadd + 2 > 16) break;
        memmove(&regions[i], &regions[i + 1], sizeof(region) * (nregions - i - 1)); nregions--;
        if (rb < a) { add[nadd] = r; add[nadd].size = (size_t)(a - rb); nadd++; }
        if (re > end) { add[nadd] = r; add[nadd].base = end; add[nadd].size = (size_t)(re - end); nadd++; }
    }
    for (int k = 0; k < nadd; k++) region_insert(add[k]);
}
void tt_memory_register(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base)
{
    vm_change changed_;   /* (when it returns) */
    mem_lock_enter();
    region_carve(((uint8_t*)base), size);   /* a section registered after its image: no overlaps */
    /* images: Windows reports the protection the image section was mapped with, PAGE_EXECUTE_WRITECOPY (bug: each section's own) */
    region_insert((region){ ((uint8_t*)base), ((uint8_t*)alloc_base), size, prot, type, type == MEM_IMAGE ? 0x80u : prot, MEM_COMMIT });
    mem_lock_leave();
}
void tt_memory_unregister(void *base)
{
    vm_change changed_;   /* (when it returns) */
    mem_lock_enter();
    uint8_t *ab = ((uint8_t*)base);
    for (int i = 0; i < nregions; ) if (regions[i].alloc_base == ab) { memmove(&regions[i], &regions[i + 1], sizeof(region) * (nregions - i - 1)); nregions--; } else i++;
    mem_lock_leave();
}

/* ---- the address-space layout of a 64-bit process (tt_address_space_init) ----
 * Windows hands out addresses bottom-up: VirtualAlloc, views and stacks of a 64-bit process lie low (below
 * 4 GiB, or at 1-3 TB for /HIGHENTROPYVA programs), far below 8 TB, and only MEM_TOP_DOWN and relocated images
 * go to the top. Linux places mappings top-down from 128 TB. Bug: every address Titania returned was above
 * 8 TB (0x7F..), which programs that pack a pointer into 43 or 44 bits (the lock-free lists of Microsoft's
 * 64-bit xaudio2_7.dll) do not survive.
 *
 * So the address space is divided at start, before anything is mapped for the program: every free range in
 * [64 KiB, 6 TB) and [8 TB, 128 TB) is reserved (PROT_NONE) and becomes a pool that only the functions below
 * allocate from, with their own bookkeeping (vm_free, under mem_lock) and MAP_FIXED over the reservation.
 * What is left free, [6 TB, 8 TB), is where the kernel puts every mapping it places itself: glibc's malloc
 * (the Windows heap), host libraries and drivers, thread stacks, TEBs. Nothing of the host can land in the
 * low range, and everything the program sees as data lies below 8 TB. Freed memory goes back to the
 * reservation. Without pools (32-bit, TITANIA_VM_LAYOUT=legacy, RLIMIT_AS) the kernel places everything. */
struct vm_range { uintptr_t lo, hi; };
constexpr uintptr_t VM_HOST_LO = (uintptr_t)(0x60000000000ull), VM_HOST_HI = (uintptr_t)(0x80000000000ull);
static vm_range vm_pool[2048]; static int vm_npool;        /* what was reserved at start: sorted, fixed after it */
static vm_range *vm_free; static int vm_nfree, vm_capfree; /* the unallocated parts of the pools, sorted (mem_lock) */
static uintptr_t vm_start = 0x10000;                       /* where bottom-up placement begins */
static uint64_t vm_free_bytes;                             /* atomic: reserved and not allocated */
bool tt_vm_low;                                            /* pools are in use: program memory lies below 8 TB */
static inline uintptr_t up64k(uintptr_t v) { return (v + 0xFFFF) & ~(uintptr_t)0xFFFF; }

/* [a, e) against the pools: the index of the pool that holds all of it, -1 if it touches none, -2 if it
 * lies partly inside one */
static int vm_pool_of(uintptr_t a, uintptr_t e)
{
    int lo = 0, hi = vm_npool;
    while (lo < hi) { int m = (lo + hi) / 2; if (vm_pool[m].hi <= a) lo = m + 1; else hi = m; }
    if (lo == vm_npool || vm_pool[lo].lo >= e) return -1;
    return vm_pool[lo].lo <= a && e <= vm_pool[lo].hi ? lo : -2;
}
static bool vm_touches_pool(uintptr_t a, uintptr_t e) { return vm_npool && vm_pool_of(a, e) != -1; }
/* the first free range that ends above a */
static int vm_free_at(uintptr_t a)
{
    int lo = 0, hi = vm_nfree;
    while (lo < hi) { int m = (lo + hi) / 2; if (vm_free[m].hi <= a) lo = m + 1; else hi = m; }
    return lo;
}
static bool vm_free_room(void)
{
    if (vm_nfree < vm_capfree) return true;
    int cap = vm_capfree ? vm_capfree * 2 : 256;
    vm_range *n = (vm_range *)realloc(vm_free, sizeof(vm_range) * cap);
    if (!n) return false;
    vm_free = n; vm_capfree = cap;
    return true;
}
/* take [a, e) out of free range i, which holds it */
static bool vm_cut(int i, uintptr_t a, uintptr_t e)
{
    vm_range r = vm_free[i];
    if (r.lo < a && e < r.hi) {
        if (!vm_free_room()) return false;
        memmove(&vm_free[i + 2], &vm_free[i + 1], sizeof(vm_range) * (vm_nfree - i - 1));
        vm_free[i].hi = a; vm_free[i + 1] = (vm_range){ e, r.hi }; vm_nfree++;
    } else if (r.lo < a) vm_free[i].hi = a;
    else if (e < r.hi) vm_free[i].lo = e;
    else { memmove(&vm_free[i], &vm_free[i + 1], sizeof(vm_range) * (vm_nfree - i - 1)); vm_nfree--; }
    __atomic_fetch_sub(&vm_free_bytes, e - a, __ATOMIC_RELAXED);
    return true;
}
/* [a, e), inside one pool, is free again. A range that is (partly) free already is a caller's bug: left alone. */
static void vm_give(uintptr_t a, uintptr_t e)
{
    int i = vm_free_at(a);
    if (i < vm_nfree && vm_free[i].lo < e) { tt_log("vm: %#lx-%#lx freed twice\n", (unsigned long)a, (unsigned long)e); return; }
    bool prev = i > 0 && vm_free[i - 1].hi == a, next = i < vm_nfree && vm_free[i].lo == e;
    if (prev && next) { vm_free[i - 1].hi = vm_free[i].hi; memmove(&vm_free[i], &vm_free[i + 1], sizeof(vm_range) * (vm_nfree - i - 1)); vm_nfree--; }
    else if (prev) vm_free[i - 1].hi = e;
    else if (next) vm_free[i].lo = a;
    else {
        if (!vm_free_room()) return;   /* out of memory for the list: the range stays reserved, unused */
        memmove(&vm_free[i + 1], &vm_free[i], sizeof(vm_range) * (vm_nfree - i));
        vm_free[i] = (vm_range){ a, e }; vm_nfree++;
    }
    __atomic_fetch_add(&vm_free_bytes, e - a, __ATOMIC_RELAXED);
}
/* a free place for span bytes that starts at lo or above and ends at hi or below, aligned: the lowest
 * (Windows' default) or, top_down, the highest. 0: none. *idx: the free range it lies in. */
static uintptr_t vm_place(size_t span, uintptr_t lo, uintptr_t hi, size_t align, bool top_down, int *idx)
{
    if (!vm_nfree || !span || hi < lo) return 0;
    if (hi > vm_free[vm_nfree - 1].hi - 1) hi = vm_free[vm_nfree - 1].hi - 1;
    if (!top_down) {
        for (int i = vm_free_at(lo); i < vm_nfree; i++) {
            uintptr_t c = vm_free[i].lo > lo ? vm_free[i].lo : lo;
            c = (c + align - 1) & ~(uintptr_t)(align - 1);
            if (c < lo || c + span < c || c + span - 1 > hi) break;   /* nothing higher fits either */
            if (c + span <= vm_free[i].hi) { *idx = i; return c; }
        }
        return 0;
    }
    int i = vm_free_at(hi);
    if (i == vm_nfree) i--;
    for (; i >= 0 && vm_free[i].hi > lo; i--) {
        uintptr_t top = vm_free[i].hi - 1 > hi ? hi + 1 : vm_free[i].hi;
        if (top < span) break;
        uintptr_t c = (top - span) & ~(uintptr_t)(align - 1);
        if (c >= vm_free[i].lo && c >= lo) { *idx = i; return c; }
    }
    return 0;
}

uintptr_t tt_max_app_address(void);
static bool beyond_user_space(const void *a);
/* [addr, addr+size) reaches beyond the highest user address */
static bool beyond_limit(const void *addr, size_t size)
{
    uintptr_t max = tt_max_app_address();
    return (uintptr_t)addr > max || size > max - (uintptr_t)addr + 1;
}
static void *map_aligned(void *hint, size_t size, int prot, int flags_extra)
{
    if (hint) {
        void *p = mmap(hint, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE | flags_extra, -1, 0);
        if (p == hint) return p;
        if (p != MAP_FAILED) { munmap(p, size); errno = EEXIST; }   /* a kernel without MAP_FIXED_NOREPLACE */
        return NULL;
    }
    /* Linux's top-down allocator often lands on a 64 KiB boundary already (Windows-style 64 KiB
     * multiples keep it there): one syscall instead of mmap + two trimming munmaps */
    uint8_t *first = (uint8_t *)mmap(NULL, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | flags_extra, -1, 0);
    if (first == MAP_FAILED) return NULL;
    if (!((uintptr_t)first & 0xFFFF)) return first;
    munmap(first, size);
    /* the space just below a top-down mapping is usually free: retry at the boundary below it */
    void *down = (void *)((uintptr_t)first & ~0xFFFFul);
    void *p = mmap(down, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE | flags_extra, -1, 0);
    if (p == down) return p;
    if (p != MAP_FAILED) munmap(p, size);
    uint8_t *raw = ((uint8_t*)mmap(NULL, size + 0x10000, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | flags_extra, -1, 0));
    if (raw == MAP_FAILED) return NULL;
    uint8_t *al = (uint8_t *)(((uintptr_t)raw + 0xFFFF) & ~0xFFFFul);
    if (al > raw) munmap(raw, al - raw);
    munmap(al + size, raw + size + 0x10000 - (al + size));
    return al;
}

/* Anonymous private memory for the program, mem_lock held: size bytes (pages) at addr (a 64 KiB boundary), or,
 * without one, placed inside [lo, hi] on an align boundary. An allocation owns the rest of its last 64 KiB
 * unit, as on Windows. NULL: errno is EEXIST when the address is taken, else ENOMEM. */
static void *vm_map_locked(void *addr, size_t size, int prot, bool top_down, uintptr_t lo = 0, uintptr_t hi = 0, size_t align = 0x10000)
{
    uintptr_t a = (uintptr_t)addr, span = up64k(size);
    bool bounded = lo || hi;
    if (span < size) { errno = ENOMEM; return NULL; }
    if (vm_npool) {
        int i = -1;
        if (a) {
            int p = a + span < a ? -2 : vm_pool_of(a, a + span);
            if (p == -2) { errno = EEXIST; return NULL; }
            if (p >= 0) {
                i = vm_free_at(a);
                if (i == vm_nfree || vm_free[i].lo > a || a + span > vm_free[i].hi) { errno = EEXIST; return NULL; }
            }
        } else {
            uintptr_t max = tt_max_app_address();
            if (!hi || hi > max) hi = max;
            if (!bounded && !top_down) a = vm_place(span, vm_start, hi, align, false, &i);   /* below the start only when all above is taken */
            if (!a) a = vm_place(span, lo > 0x10000 ? lo : 0x10000, hi, align, top_down, &i);
            if (!a) { errno = ENOMEM; return NULL; }
        }
        if (i >= 0) {
            if (!vm_cut(i, a, a + span)) { errno = ENOMEM; return NULL; }
            /* a free range of a pool is a fresh reservation (never touched, no access: tt_address_space_init and
             * vm_unmap_locked map it so): a reservation costs no system call, a commit one mprotect. (Mapping
             * over it measured 0.4-1 us more per VirtualAlloc/VirtualFree pair than the kernel's own placement.) */
            if (prot != PROT_NONE && mprotect((void *)a, size, prot) != 0) { int e = errno; vm_give(a, a + span); errno = e == EEXIST ? ENOMEM : e; return NULL; }
            return (void *)a;
        }
    }
    return map_aligned(addr, size, prot, 0);   /* no pools, or an address outside them: wherever the kernel has room */
}
/* give memory from vm_map_locked back (all of it). anon: nothing but the anonymous memory of vm_map_locked was
 * ever mapped there (no view, no image). */
static int vm_test_remap_fail;   /* TITANIA_VM_TEST=remapfail (tests): the re-reservation below fails as it does at vm.max_map_count */
static void vm_unmap_locked(void *addr, size_t size, bool anon = false)
{
    uintptr_t a = (uintptr_t)addr, e = up64k(a + size);
    if (vm_npool && vm_pool_of(a, e) >= 0) {
        /* A free range of a pool must be a fresh reservation: vm_map_locked only changes its protection. Bug: a
         * failed re-reservation (ENOMEM: the kernel's limit on the number of mappings, when the range has to be cut
         * out of a larger one) was ignored, and the range went back to the pool with its old contents and access:
         * the next VirtualAlloc there returned memory that was not zero, a reservation there was accessible. */
        if (__builtin_expect(vm_test_remap_fail, 0) || mmap(addr, e - a, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0) == MAP_FAILED) {
            /* anonymous memory: dropping the pages and the access gives the same, without a new mapping */
            bool ok = anon && madvise(addr, e - a, MADV_DONTNEED) == 0 && mprotect(addr, e - a, PROT_NONE) == 0;
            if (!ok) {   /* neither: the range is never handed out again (the address space is lost, not the program's data integrity) */
                mprotect(addr, e - a, PROT_NONE);
                static int said;
                if (__atomic_fetch_add(&said, 1, __ATOMIC_RELAXED) < 4) tt_log("vm: %#lx-%#lx could not be reserved again: the range stays unused\n", (unsigned long)a, (unsigned long)e);
                return;
            }
        }
        vm_give(a, e);
    } else munmap(addr, size);
}
/* for the loader and file views: address space for an image or a view (TT_VM_TOP_DOWN: from the top, where
 * Windows puts relocated images). The caller maps what it likes over it and gives all of it back. */
void *tt_vm_map(void *addr, size_t size, int prot, unsigned flags)
{
    vm_change changed_;   /* (when it returns) */
    size = (size + 0xFFF) & ~(size_t)0xFFF;
    if (!size || ((uintptr_t)addr & 0xFFFF)) { errno = EINVAL; return NULL; }
    mem_lock_enter();
    void *p = vm_map_locked(addr, size, prot, flags & 1 /* TT_VM_TOP_DOWN */);
    int e = errno;
    mem_lock_leave();
    errno = e;
    return p;
}
void tt_vm_unmap(void *addr, size_t size)
{
    vm_change changed_;   /* (when it returns) */
    mem_lock_enter();
    vm_unmap_locked(addr, (size + 0xFFF) & ~(size_t)0xFFF);
    mem_lock_leave();
}

/* a free address for size bytes inside [lo, hi] (not taken: the caller maps there and retries when another
 * thread was faster). 0: none; (uintptr_t)-1: no pools. */
uintptr_t tt_vm_find(size_t size, uintptr_t lo, uintptr_t hi, size_t align, bool top_down)
{
    if (!vm_npool) return (uintptr_t)-1;
    uintptr_t max = tt_max_app_address(); int i;
    mem_lock_enter();
    uintptr_t a = vm_place(up64k(size), lo > 0x10000 ? lo : 0x10000, !hi || hi > max ? max : hi, align < 0x10000 ? 0x10000 : align, top_down, &i);
    mem_lock_leave();
    return a;
}
/* a new allocation (mem_lock held): at hint, or placed in [lo, hi] */
static void *alloc_new_locked(void *hint, size_t size, DWORD type, DWORD prot, uintptr_t lo, uintptr_t hi, size_t align)
{
    int p = (type & MEM_COMMIT) ? win_to_prot(prot) : PROT_NONE;
    void *res = vm_map_locked(hint, size, p, type & MEM_TOP_DOWN, lo, hi, align);
    if (res) {
        if (type & MEM_LARGE_PAGES) madvise(res, size, MADV_HUGEPAGE);
        /* MEM_WRITE_WATCH (src/writewatch.cpp): without kernel support the allocation fails, as Windows does where
         * the memory manager cannot watch (callers such as the .NET GC then work without) */
        extern bool tt_write_watch_add(void *base, size_t size);
        if ((type & 0x200000) && !tt_write_watch_add(res, size)) {
            vm_unmap_locked(res, size, true);
            errno = ENOTSUP;
            return NULL;
        }
        region_insert((region){ ((uint8_t*)res), ((uint8_t*)res), size, (type & MEM_COMMIT) ? prot : 0, MEM_PRIVATE, prot, (DWORD)((type & MEM_COMMIT) ? MEM_COMMIT : MEM_RESERVE) });
    }
    return res;
}
/* VirtualAlloc of new memory that lies inside [lo, hi] on an align boundary (NtAllocateVirtualMemory's
 * zero_bits, VirtualAlloc2's address requirements), from the pools' bookkeeping: no search through the
 * kernel's list of mappings, no race with other threads. (void *)-1 without pools: the caller searches. */
void *tt_virtual_alloc_placed(SIZE_T size, DWORD type, DWORD prot, uintptr_t lo, uintptr_t hi, size_t align)
{
    if (!vm_npool) return (void *)-1;
    size = (size + 0xFFF) & ~0xFFFul;
    if (!size) return NULL;
    mem_lock_enter();
    void *res = alloc_new_locked(NULL, size, type, prot, lo, hi, align < 0x10000 ? 0x10000 : align);
    mem_lock_leave();
    return res;
}
/* VirtualAlloc's work, the error in *err (no TEB needed: the handle broker serves VirtualAllocEx from other processes) */
void *tt_virtual_alloc(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err)
{
    vm_change changed_;   /* (when it returns) */
    *err = 0;
    if (!size || size > tt_max_app_address() + 1) { *err = (ERROR_INVALID_PARAMETER); return NULL; }   /* more than user space holds: STATUS_INVALID_PARAMETER_4 */
    const SIZE_T bytes = size;
    size = (size + 0xFFF) & ~0xFFFul;
    /* Bug: an address beyond user space was tried like any other (32-bit: and granted, above the 2 GiB of a
     * program that is not large-address-aware). Windows: STATUS_INVALID_PARAMETER_2/_4. */
    if (addr && beyond_limit(addr, size)) { *err = (ERROR_INVALID_PARAMETER); return NULL; }
    /* PAGE_GUARD goes with an access: not with PAGE_NOACCESS (Windows: ERROR_INVALID_PARAMETER) */
    if ((type & MEM_COMMIT) && (prot & 0x100) && (prot & 0xFF) == 0x01) { *err = (ERROR_INVALID_PARAMETER); return NULL; }
    /* MEM_WRITE_WATCH (src/writewatch.cpp) only with a new reservation */
    if ((type & 0x200000) && !(type & MEM_RESERVE)) { *err = (ERROR_INVALID_PARAMETER); return NULL; }
    mem_lock_enter();
    void *res = NULL;
    if (addr && !(type & MEM_RESERVE)) {
        /* commit (part of) an existing reservation */
        uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
        int i = region_find(a);
        size = (((uintptr_t)addr + bytes + 0xFFF) & ~0xFFFul) - (uintptr_t)a;   /* the pages the range touches (bug: an address inside a page lost the last one) */
        if (i < 0 || !range_in_allocation(i, a, size, false)) { mem_lock_leave(); *err = (487 /* ERROR_INVALID_ADDRESS */); return NULL; }
        if (type & MEM_RESET) { madvise(a, size, MADV_DONTNEED); res = a; }
        else if (mprotect(a, size, win_to_prot(prot)) == 0) {
            res = a;
            region_set(a, size, prot, MEM_COMMIT);   /* the range may span regions split earlier */
        }
    } else res = alloc_new_locked(addr ? (void *)((uintptr_t)addr & ~0xFFFFul) : NULL, size, type, prot, 0, 0, 0x10000);
    mem_lock_leave();
    /* a given address that is taken: ERROR_INVALID_ADDRESS (STATUS_CONFLICTING_ADDRESSES), as on Windows; callers
     * that place memory themselves (NtAllocateVirtualMemoryEx with limits) tell a lost race from no memory by it */
    if (!res) *err = (addr && (type & MEM_RESERVE) && errno == EEXIST ? 487 /* ERROR_INVALID_ADDRESS */ : errno == ENOTSUP ? 50 /* ERROR_NOT_SUPPORTED */ : ERROR_NOT_ENOUGH_MEMORY);
    return res;
}
static WINAPI void *tt_VirtualAlloc(void *addr, SIZE_T size, DWORD type, DWORD prot)
{
    DWORD e;
    void *r = tt_virtual_alloc(addr, size, type, prot, &e);
    if (!r) tt_set_last_error(e);
    return r;
}
/* The ...Ex calls (and the Nt ones) on another Titania process run there, through its handle broker (VirtualAllocEx &
 * co.: Chromium's sandbox reserves thunk memory in its suspended target and patches the target's ntdll; bug: the
 * process handle was ignored and the call changed the caller's own memory). The rights are checked here, on the
 * caller's handle, as Windows does. */
DWORD tt_vm_target(HANDLE p, DWORD need, pid_t *pid)
{
    *pid = 0;
    if (p == (HANDLE)(LONG_PTR)-1) return 0;
    tt::Ref o = tt::handle(p, TT_OBJ_PROCESS);
    if (!o) return ERROR_INVALID_HANDLE;
    DWORD granted = tt_handle_access(p);
    if (granted && (granted & need) != need) return ERROR_ACCESS_DENIED;
    if (o->u.process.pid == getpid()) return 0;
    tt_spawn_wait_setup(p);   /* a child that was just created: once its image and imports are mapped */
    *pid = o->u.process.pid;
    return 0;
}
NTSTATUS tt_vm_status(DWORD err, int op)
{
    switch (err) {
    case 0: return 0;
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
    case ERROR_INVALID_HANDLE: return (NTSTATUS)0xC0000008;
    case ERROR_INVALID_PARAMETER: return (NTSTATUS)0xC000000D;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    case 24: return (NTSTATUS)0xC0000004;                         /* STATUS_INFO_LENGTH_MISMATCH */
    case 50: return (NTSTATUS)0xC00000BB;                         /* STATUS_NOT_SUPPORTED */
    case 998: return (NTSTATUS)0xC0000005;
    case 487:   /* ERROR_INVALID_ADDRESS */
        return op == TT_VM_ALLOC ? (NTSTATUS)0xC0000018 /* STATUS_CONFLICTING_ADDRESSES */ : op == TT_VM_FREE ? (NTSTATUS)0xC00000A0 /* STATUS_MEMORY_NOT_ALLOCATED */ :
               op == TT_VM_PROTECT ? (NTSTATUS)0xC0000045 /* as the local call */ : (NTSTATUS)0xC000000D;
    default: return op == TT_VM_PROTECT ? (NTSTATUS)0xC0000045 : (NTSTATUS)0xC000000D;
    }
}
static WINAPI void *tt_VirtualAllocEx(HANDLE p, void *a, SIZE_T s, DWORD t, DWORD pr)
{
    pid_t pid; DWORD e = tt_vm_target(p, 0x8 /* PROCESS_VM_OPERATION */, &pid);
    if (e) { tt_set_last_error(e); return NULL; }
    if (!pid) return tt_VirtualAlloc(a, s, t, pr);
    uint64_t at = 0;
    if ((e = tt_hbroker_vm(pid, TT_VM_ALLOC, (uintptr_t)a, s, t, pr, 0, &at, NULL))) { tt_set_last_error(e); return NULL; }
    return (void *)(uintptr_t)at;
}

/* VirtualFree/NtFreeVirtualMemory: VirtualAlloc memory only. MEM_RELEASE takes the allocation base
 * and size 0; MEM_DECOMMIT a range. Bug: MEM_RELEASE of any address inside a region (an image, a
 * file view, the middle of an allocation) unmapped the whole thing; Windows refuses (images and
 * views: STATUS_INVALID_PARAMETER, not the base: STATUS_FREE_VM_NOT_AT_BASE). */
NTSTATUS tt_virtual_free(void *addr, SIZE_T size, DWORD type)
{
    vm_change changed_;   /* (when it returns) */
    if (!addr || (type != MEM_RELEASE && type != MEM_DECOMMIT)) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    mem_lock_enter();
    int i = region_find(addr);
    if (i < 0) { mem_lock_leave(); return (NTSTATUS)0xC00000A0; }                               /* STATUS_MEMORY_NOT_ALLOCATED */
    if (regions[i].type == 0x1000000 /* MEM_IMAGE */ || regions[i].type == 0x40000 /* MEM_MAPPED */) { mem_lock_leave(); return (NTSTATUS)0xC000000D; }
    if (type & MEM_RELEASE) {
        uint8_t *ab = regions[i].alloc_base;
        if (size) { mem_lock_leave(); return (NTSTATUS)0xC000000D; }
        if ((uint8_t *)addr != ab) { mem_lock_leave(); return (NTSTATUS)0xC000009F; }             /* STATUS_FREE_VM_NOT_AT_BASE */
        size_t total = 0;
        for (int k = 0; k < nregions; k++) if (regions[k].alloc_base == ab) { uint8_t *e = regions[k].base + regions[k].size; if ((size_t)(e - ab) > total) total = e - ab; }
        if (tt_debug > 1) TT_TRACE("VirtualFree(%p): release %p+%#zx (region %p+%#zx type %#x)\n", addr, ab, total, regions[i].base, regions[i].size, regions[i].type);
        vm_unmap_locked(ab, total, true);
        extern void tt_write_watch_remove(void *base);
        tt_write_watch_remove(ab);
        for (int k = 0; k < nregions; ) if (regions[k].alloc_base == ab) { memmove(&regions[k], &regions[k + 1], sizeof(region) * (nregions - k - 1)); nregions--; } else k++;
    } else {
        uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
        if (!size) {   /* size 0: the whole allocation, and only from its base (Windows; bug: to the end of one region) */
            uint8_t *ab = regions[i].alloc_base, *e = a;
            if (a != ab) { mem_lock_leave(); return (NTSTATUS)0xC000009F; }   /* STATUS_FREE_VM_NOT_AT_BASE */
            for (int k = i; k < nregions && regions[k].alloc_base == ab; k++) e = regions[k].base + regions[k].size;
            size = (size_t)(e - a);
        } else size = (((uintptr_t)addr + size + 0xFFF) & ~0xFFFul) - (uintptr_t)a;
        if (!range_in_allocation(i, a, size, false)) { mem_lock_leave(); return (NTSTATUS)0xC000001A; }   /* STATUS_UNABLE_TO_FREE_VM */
        mmap(a, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
        extern void tt_write_watch_rearm(void *addr, size_t size);
        tt_write_watch_rearm(a, size);   /* a watched range keeps its watch on the new pages */
        region_set(a, size, 0, MEM_RESERVE);   /* reserved pages have no protection */
    }
    mem_lock_leave();
    return 0;
}
static WINAPI BOOL tt_VirtualFree(void *addr, SIZE_T size, DWORD type)
{
    NTSTATUS st = tt_virtual_free(addr, size, type);
    if (!st) return TRUE;
    tt_set_last_error(st == (NTSTATUS)0xC000000D ? ERROR_INVALID_PARAMETER : 487 /* ERROR_INVALID_ADDRESS */);
    return FALSE;
}
static WINAPI BOOL tt_VirtualFreeEx(HANDLE p, void *a, SIZE_T s, DWORD t)
{
    pid_t pid; DWORD e = tt_vm_target(p, 0x8 /* PROCESS_VM_OPERATION */, &pid);
    if (e) { tt_set_last_error(e); return FALSE; }
    if (!pid) return tt_VirtualFree(a, s, t);
    if ((e = tt_hbroker_vm(pid, TT_VM_FREE, (uintptr_t)a, s, t, 0, 0, NULL, NULL))) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}

/* protection of host memory (Titania itself, libraries) from /proc/self/maps, as PAGE_* */
static DWORD host_prot(const void *a)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0x04;
    char line[512], perms[8]; DWORD r = 0x04;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo, hi;
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) != 3) continue;
        if ((uint64_t)(uintptr_t)a < lo || (uint64_t)(uintptr_t)a >= hi) continue;
        bool rd = perms[0] == 'r', wr = perms[1] == 'w', ex = perms[2] == 'x';
        r = ex ? (wr ? 0x40 : rd ? 0x20 : 0x10) : (wr ? 0x04 : rd ? 0x02 : 0x01);
        break;
    }
    fclose(f);
    return r;
}
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);
/* VirtualProtect's work: 0 or the error (no TEB needed, as tt_virtual_alloc) */
DWORD tt_virtual_protect(void *addr, SIZE_T size, DWORD prot, DWORD *old)
{
    vm_change changed_;   /* (when it returns) */
    tt_lazy_export_dir(addr, size ? size : 1);   /* a builtin's export directory not built yet: its real contents first */
    uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
    size_t len = (((uintptr_t)addr + size + 0xFFF) & ~0xFFFul) - (uintptr_t)a;
    mem_lock_enter();
    int i = region_find(a);
    if (i < 0) {
        /* host code: programs patch exported functions in place (crash reporters hook
         * SetUnhandledExceptionFilter, overlays hook Present) and may ask for PAGE_READWRITE. The
         * rest of the page is still Titania's code, so it stays executable. */
        bool free_pool = vm_touches_pool((uintptr_t)a, (uintptr_t)a + (len ? len : 1));   /* no region there: free address space (reserved by the runtime) */
        mem_lock_leave();
        if (free_pool) { return 487 /* ERROR_INVALID_ADDRESS */; }
        if ((prot & 0x100) && (prot & 0xFF) == 0x01) { return ERROR_INVALID_PARAMETER; }   /* PAGE_GUARD does not go with PAGE_NOACCESS */
        DWORD cur = host_prot(a);
        /* PAGE_GUARD here (a heap block, a stack): the table of host guard pages, see host_guard. The table and the
         * pages change together under the lock (a guard fault on another thread reads both). */
        mem_lock_enter();
        if (int k = hguard_find((uintptr_t)a); k >= 0) cur = hguard[k].prot | 0x100;
        DWORD np = prot & ~0x100u;
        if ((cur & 0xF0) && np != 0x01 /* PAGE_NOACCESS */ && !(np & 0xF0))
            np = (np & 0x0C) ? 0x40 : 0x20;   /* RW/WC -> RWX, R -> RX */
        hguard_remove_locked((uintptr_t)a, (uintptr_t)a + len);   /* first: it may free the entry the new guard needs */
        bool guard = (prot & 0x100) && len && nhguard < (int)(sizeof hguard / sizeof hguard[0]);   /* table full: without the guard, never a page lost for good */
        /* nothing mapped there (ENOMEM): Windows' answer for an address that is not allocated */
        if (mprotect(a, len, guard ? PROT_NONE : win_to_prot(np)) != 0) {
            int e = errno;
            mem_lock_leave();
            return e == ENOMEM ? 487 /* ERROR_INVALID_ADDRESS */ : tt_errno_to_win(e);
        }
        if (guard) {
            hguard[nhguard++] = (host_guard){ (uintptr_t)a, (uintptr_t)a + len, np };
            for (uintptr_t &p : hguard_lifted) if (p >= (uintptr_t)a && p < (uintptr_t)a + len) p = 0;
            __atomic_store_n(&vm_guards, 1, __ATOMIC_RELAXED);
        }
        mem_lock_leave();
        if (old) *old = cur;
        TT_TRACE("VirtualProtect(%p, %#zx) on host memory: %#x -> %#x%s\n", addr, size, cur, np, guard ? " guard" : "");
        return 0;
    }
    /* Windows: the range lies in one allocation and is committed (ERROR_INVALID_ADDRESS), PAGE_GUARD does not go
     * with PAGE_NOACCESS, and the old protection must have somewhere to go (ERROR_NOACCESS) */
    DWORD bad = !old ? 998 /* ERROR_NOACCESS */ : (prot & 0x100) && (prot & 0xFF) == 0x01 ? ERROR_INVALID_PARAMETER :
                !range_in_allocation(i, a, len, true) ? 487 /* ERROR_INVALID_ADDRESS */ : 0;
    if (bad) { mem_lock_leave(); return bad; }
    if (old) *old = regions[i].prot;
    if (i >= 0 && tt_debug && regions[i].prot != 0x04 && regions[i].prot != 0x08)
        TT_TRACE("VirtualProtect(%p, %#zx, %#x): old %#x from region %p+%#zx state %#x type %#x\n", addr, size, prot, regions[i].prot, regions[i].base, regions[i].size, regions[i].state, regions[i].type);
    /* under the lock: the table and the pages change together (a guard fault on another thread reads both) */
    if (mprotect(a, len, win_to_prot(prot)) != 0) { int e = errno; mem_lock_leave(); return tt_errno_to_win(e); }
    region_set(a, len, prot, 0);
    mem_lock_leave();
    return 0;
}
static WINAPI BOOL tt_VirtualProtect(void *addr, SIZE_T size, DWORD prot, DWORD *old)
{
    DWORD e = tt_virtual_protect(addr, size, prot, old);
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_VirtualProtectEx(HANDLE p, void *a, SIZE_T s, DWORD pr, DWORD *o)
{
    pid_t pid; DWORD e = tt_vm_target(p, 0x8 /* PROCESS_VM_OPERATION */, &pid);
    if (e) { tt_set_last_error(e); return FALSE; }
    if (!pid) return tt_VirtualProtect(a, s, pr, o);
    if (!o) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    uint64_t old = 0;
    if ((e = tt_hbroker_vm(pid, TT_VM_PROTECT, (uintptr_t)a, s, 0, pr, 0, &old, NULL))) { tt_set_last_error(e); return FALSE; }
    *o = (DWORD)old;
    return TRUE;
}

typedef struct {
    void *BaseAddress, *AllocationBase; DWORD AllocationProtect;
#ifdef __x86_64__
    WORD PartitionId;   /* 64-bit only */
#endif
    SIZE_T RegionSize; DWORD State, Protect, Type;
} MEMORY_BASIC_INFORMATION;
static_assert(sizeof(MEMORY_BASIC_INFORMATION) == (TT_64 ? 48 : 28), "MEMORY_BASIC_INFORMATION");

/* fall back to /proc/self/maps for memory we did not allocate (host libraries, stacks). Regions end with user
 * space (bug: a free range ran on to the next host mapping beyond it, and an address above the last mapping
 * was an error instead of free). */
static bool query_maps(const void *a, MEMORY_BASIC_INFORMATION *mbi)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512]; uintptr_t lo, hi, prev_hi = 0, top = tt_max_app_address() + 1; char perms[8];
    bool found = false, in_space = (uintptr_t)a < top;
    /* a host library or the runtime itself (the code of the builtin DLLs): consecutive private mappings of one
     * file, one of them executable. Reported as an image, as the DLL would be on Windows (bug: MEM_PRIVATE; programs
     * check that code they are about to call lies in an image). */
    unsigned long long ser_ino = 0; uintptr_t ser_lo = 0, ser_hi = 0; bool ser_exec = false, in_series = false;
    auto hole = [&](uintptr_t end) {
        if (in_space && end > top) end = top;
        mbi->BaseAddress = (void *)prev_hi; mbi->AllocationBase = NULL; mbi->RegionSize = end - prev_hi;
        mbi->State = MEM_FREE; mbi->Protect = 0x01; mbi->Type = 0; mbi->AllocationProtect = 0;
        found = true;
    };
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo_, hi_, off_, ino = 0; unsigned ma, mi; int path_at = 0;
        if (sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %n", &lo_, &hi_, perms, &off_, &ma, &mi, &ino, &path_at) < 7) continue;
        lo = (uintptr_t)lo_; hi = (uintptr_t)hi_;
        if (hi_ > (unsigned long long)~(uintptr_t)0) hi = ~(uintptr_t)0xFFF;
        bool file = ino && perms[3] == 'p' && path_at && line[path_at] == '/' && strncmp(line + path_at, "/memfd:", 7) && strncmp(line + path_at, "/dev/", 5);
        if (!(file && ino == ser_ino && lo == ser_hi)) {
            if (found) break;   /* the series of the mapping asked about has ended */
            ser_ino = file ? ino : 0; ser_lo = lo; ser_exec = false;
        }
        ser_hi = hi; if (file && perms[2] == 'x') ser_exec = true;
        if (found) continue;
        if ((uintptr_t)a < lo) { hole(lo); break; }
        if ((uintptr_t)a < hi) {
            int p = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) | (perms[2] == 'x' ? PROT_EXEC : 0);
            DWORD wp = (p & PROT_EXEC) ? ((p & PROT_WRITE) ? 0x40 : 0x20) : (p & PROT_WRITE) ? 0x04 : (p & PROT_READ) ? 0x02 : 0x01;
            if (in_space && hi > top) hi = top;
            /* A thread's stack is an allocation of its own. The host's map merges it with whatever private
             * memory lies next to it, and a program that takes the end of the region around its stack pointer
             * for the stack's base reads past the stack into the neighbour (the Boehm collector of Unity's Mono:
             * it faulted in an unmapped page beyond the stack on every collection and never finished the first
             * one, so Unity games hung at start) */
            uintptr_t abase = lo;
            bool in_stack = false;
            pthread_mutex_lock(&tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) {
                if (t->finished || !t->teb || !t->stack_base) continue;
                uintptr_t slo = *(uintptr_t *)(t->teb + TEB_DeallocationStack), shi = (uintptr_t)t->stack_base;
                if (!slo || slo >= shi || shi <= lo || slo >= hi) continue;
                if ((uintptr_t)a >= slo && (uintptr_t)a < shi) { if (lo < slo) lo = slo; if (hi > shi) hi = shi; abase = slo; in_stack = true; break; }
                if ((uintptr_t)a >= shi) { if (lo < shi) lo = abase = shi; }
                else if (hi > slo) hi = slo;
            }
            pthread_mutex_unlock(&tt_threads_lock);
            mbi->BaseAddress = (void *)lo; mbi->AllocationBase = (void *)abase; mbi->RegionSize = hi - lo;
            mbi->State = MEM_COMMIT; mbi->Protect = wp; mbi->AllocationProtect = wp; mbi->Type = MEM_PRIVATE;
            if (in_stack) {
                /* the stack's allocation is PAGE_READWRITE; its pages without access are the zone at its end
                 * (tt_stack_guard_arm: the first touch is STATUS_STACK_OVERFLOW), which is to the program what
                 * the not yet committed end of a stack is on Windows: reserved. (Not "committed, no access": the
                 * fault handlers' table would disagree with the pages, and a scanner of committed stack memory
                 * would run into the zone.) A guard page the program put there itself: see tt_VirtualQuery. */
                mbi->AllocationProtect = 0x04;
                if (wp == 0x01) { mbi->State = MEM_RESERVE; mbi->Protect = 0; }
            }
            found = true; in_series = file;
            if (!file) break;
        }
        prev_hi = hi;
    }
    fclose(f);
    if (in_series && ser_exec) { mbi->Type = MEM_IMAGE; mbi->AllocationBase = (void *)ser_lo; mbi->AllocationProtect = 0x80; }
    if (!found && in_space) hole(top);   /* above the last mapping */
    return found;
}

/* Windows answers for the page asked about: BaseAddress is that page and RegionSize runs from it to the end of
 * the pages with the same attributes; the start of the run is not reported. Bug: the start of the run and its
 * whole size came back, and a program that adds RegionSize to its own page-aligned address overshot by the
 * distance from the start (the Boehm collector of Unity's Mono finds a thread's stack base as "page of the
 * stack pointer + RegionSize": it scanned up to 16 MiB past the stack and hung, see query_maps) */
static void query_from_page(const void *addr, MEMORY_BASIC_INFORMATION *mbi)
{
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)0xFFF, base = (uintptr_t)mbi->BaseAddress;
    if (page <= base || page - base >= mbi->RegionSize) return;
    mbi->RegionSize -= page - base;
    mbi->BaseAddress = (void *)page;
}
/* VirtualQuery's work, the error in *err (no TEB needed, as tt_virtual_alloc) */
SIZE_T tt_virtual_query(const void *addr, void *mbi_, SIZE_T len, DWORD *err)
{
    MEMORY_BASIC_INFORMATION *mbi = (MEMORY_BASIC_INFORMATION *)mbi_;
    *err = 0;
    if (len < sizeof *mbi) { *err = (24 /* ERROR_BAD_LENGTH: STATUS_INFO_LENGTH_MISMATCH (bug: ERROR_INSUFFICIENT_BUFFER) */); return 0; }
    memset(mbi, 0, sizeof *mbi);
    tt_lazy_export_dir(addr, 1);   /* not "no access" for a builtin's export directory that was never read */
    mem_lock_enter();
    int i = region_find(addr);
    if (i >= 0) {
        /* Windows: from the page asked about to the end of the run of pages with the same attributes in this
         * allocation. Bug: the table's entry was reported: its start as BaseAddress, and one piece of a run
         * that VirtualProtect or a guard fault had split. */
        region *r = &regions[i];
        uint8_t *page = (uint8_t *)((uintptr_t)addr & ~(uintptr_t)0xFFF), *end = r->base + r->size;
        for (int k = i + 1; k < nregions && regions[k].base == end && regions[k].alloc_base == r->alloc_base && regions[k].state == r->state &&
                            regions[k].type == r->type && (r->state != MEM_COMMIT || regions[k].prot == r->prot); k++) end = regions[k].base + regions[k].size;
        mbi->BaseAddress = page; mbi->AllocationBase = r->alloc_base; mbi->AllocationProtect = r->alloc_prot;
        mbi->RegionSize = (SIZE_T)(end - page); mbi->State = r->state; mbi->Protect = r->state == MEM_COMMIT ? r->prot : 0; mbi->Type = r->type;
        mem_lock_leave();
        query_from_page(addr, mbi);
        return sizeof *mbi;
    }
    /* inside a pool and no region: free, up to the next region or the pool's end. (Bug while writing the pools:
     * the reservation showed as committed PAGE_NOACCESS memory, 6 TB of it, from /proc/self/maps.) */
    if (int pi = vm_npool ? vm_pool_of((uintptr_t)addr, (uintptr_t)addr + 1) : -1; pi >= 0) {
        uintptr_t a = (uintptr_t)addr & ~(uintptr_t)0xFFF, e = vm_pool[pi].hi;
        int lo = 0, hi = nregions;
        while (lo < hi) { int m = (lo + hi) / 2; if ((uintptr_t)regions[m].base <= a) lo = m + 1; else hi = m; }
        if (lo < nregions && (uintptr_t)regions[lo].base < e) e = (uintptr_t)regions[lo].base;
        mem_lock_leave();
        mbi->BaseAddress = (void *)a; mbi->RegionSize = e - a; mbi->State = MEM_FREE; mbi->Protect = 0x01;
        return sizeof *mbi;
    }
    mem_lock_leave();
    /* Bug: addresses beyond user space were answered from the host's mappings (the reservation that keeps a
     * 32-bit program below 2 GiB showed as committed memory); Windows fails with ERROR_INVALID_PARAMETER, which
     * is how programs that walk their address space with VirtualQuery find its end. */
    uintptr_t max = tt_max_app_address();
    if ((uintptr_t)addr > max && (uintptr_t)addr - max <= 0x10000) {   /* the 64 KiB no-access zone that ends user space: reserved */
        mbi->BaseAddress = (void *)((uintptr_t)addr & ~(uintptr_t)0xFFF); mbi->AllocationBase = (void *)(max + 1); mbi->AllocationProtect = 0x01;
        mbi->RegionSize = max + 1 + 0x10000 - (uintptr_t)mbi->BaseAddress; mbi->State = MEM_RESERVE; mbi->Protect = 0; mbi->Type = MEM_PRIVATE;
        return sizeof *mbi;
    }
    if (beyond_user_space(addr) || !query_maps(addr, mbi)) { *err = (ERROR_INVALID_PARAMETER); return 0; }
    if (vm_npool) {   /* the kernel lists a pool's reservation and what borders it as one mapping: the pools are answered above */
        uintptr_t a = (uintptr_t)addr, b = (uintptr_t)mbi->BaseAddress, e = b + mbi->RegionSize;
        int lo = 0, hi = vm_npool;
        while (lo < hi) { int m = (lo + hi) / 2; if (vm_pool[m].hi <= a) lo = m + 1; else hi = m; }
        if (lo < vm_npool && vm_pool[lo].lo < e) e = vm_pool[lo].lo;
        if (lo > 0 && vm_pool[lo - 1].hi > b) b = vm_pool[lo - 1].hi;
        if (mbi->AllocationBase == mbi->BaseAddress && mbi->Type != MEM_IMAGE) mbi->AllocationBase = (void *)b;
        mbi->BaseAddress = (void *)b; mbi->RegionSize = e - b;
    }
    query_from_page(addr, mbi);
    if (__atomic_load_n(&vm_guards, __ATOMIC_RELAXED)) {
        /* a guard page on memory without a region (host_guard: a heap block, a stack): committed, with the
         * protection behind the guard and PAGE_GUARD, to the end of the guarded range. (Bug: "no access".) */
        mem_lock_enter();
        uintptr_t b = (uintptr_t)mbi->BaseAddress, e = b + mbi->RegionSize;
        if (int k = hguard_find(b); k >= 0) {
            if (hguard[k].hi < e) e = hguard[k].hi;
            mbi->State = MEM_COMMIT; mbi->Protect = hguard[k].prot | 0x100; mbi->RegionSize = e - b;
        } else for (int j = 0; j < nhguard; j++) if (hguard[j].lo > b && hguard[j].lo < e) { e = hguard[j].lo; mbi->RegionSize = e - b; }
        mem_lock_leave();
    }
    return sizeof *mbi;
}
static WINAPI SIZE_T tt_VirtualQuery(const void *addr, MEMORY_BASIC_INFORMATION *mbi, SIZE_T len)
{
    DWORD e;
    SIZE_T r = tt_virtual_query(addr, mbi, len, &e);
    if (!r) tt_set_last_error(e);
    return r;
}
/* another process's answer as our MEMORY_BASIC_INFORMATION: false when it lies beyond what we can address (a 32-bit
 * caller, a 64-bit target) */
bool tt_vm_mbi_native(const tt_vm_mbi &v, void *out)
{
    MEMORY_BASIC_INFORMATION *m = (MEMORY_BASIC_INFORMATION *)out;
    const uint64_t top = (uint64_t)UINTPTR_MAX;
    if (v.base > top) return false;
    memset(m, 0, sizeof *m);
    m->BaseAddress = (void *)(uintptr_t)v.base; m->AllocationBase = (void *)(uintptr_t)(v.alloc_base <= top ? v.alloc_base : 0);
    m->AllocationProtect = v.alloc_prot; m->State = v.state; m->Protect = v.protect; m->Type = v.type;
    m->RegionSize = (SIZE_T)(v.size - 1 <= top - v.base ? v.size : top - v.base + 1);
    return true;
}
static WINAPI SIZE_T tt_VirtualQueryEx(HANDLE p, const void *a, MEMORY_BASIC_INFORMATION *m, SIZE_T l)
{
    pid_t pid; DWORD e = tt_vm_target(p, 0x400 /* PROCESS_QUERY_INFORMATION */, &pid);
    if (e) { tt_set_last_error(e); return 0; }
    if (!pid) return tt_VirtualQuery(a, m, l);
    if (l < sizeof *m) { tt_set_last_error(24 /* ERROR_BAD_LENGTH */); return 0; }
    tt_vm_mbi v;
    if ((e = tt_hbroker_vm(pid, TT_VM_QUERY, (uintptr_t)a, 0, 0, 0, 0, NULL, &v))) { tt_set_last_error(e); return 0; }
    if (!tt_vm_mbi_native(v, m)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return sizeof *m;
}
static WINAPI BOOL tt_FlushInstructionCache(HANDLE p, const void *a, SIZE_T s) { (void)p; (void)a; (void)s; return TRUE; }
static WINAPI void tt_FlushProcessWriteBuffers(void) { __atomic_thread_fence(__ATOMIC_SEQ_CST); syscall(SYS_membarrier, 1 << 1 /* PRIVATE_EXPEDITED */, 0, 0); }
static WINAPI SIZE_T tt_GetLargePageMinimum(void) { return 2u << 20; }

/* ------------------------------------------------------------------ heap */
/* One allocator for the whole process, as on Windows, where the CRT heap, the process heap,
 * LocalAlloc/GlobalAlloc and CoTaskMemAlloc all end up in the same heap and programs mix them
 * (free() on HeapAlloc memory, HeapFree on malloc memory; Notepad++ and Unity do).
 * Blocks carry a 16-byte header: the requested size (exact HeapSize/_msize) and a magic tied
 * to the block address, so a pointer Titania got from glibc directly is still freed correctly.
 * glibc malloc (per-thread arenas) is underneath; a game-tuned allocator can replace it here. */
#define HEAP_ZERO_MEMORY 0x8
#define HEAP_REALLOC_IN_PLACE_ONLY 0x10
#define PROCESS_HEAP ((HANDLE)0x10000)
static inline size_t heap_magic(const void *user) { return (size_t)0x48434C4E5449544Eull ^ (size_t)(uintptr_t)user; }

/* A block from above 8 TB (64-bit, see the address-space layout above): the only memory malloc has up there is
 * what was left of the heap glibc started after the executable, a bounded amount. Such a block is kept, never
 * handed out, and another one is taken. */
#ifdef __x86_64__
__attribute__((noinline, cold)) static size_t *heap_low_retry(size_t *p, size_t total, bool zero)
{
    /* until malloc has no such block left: what the old heap holds is bounded (it cannot grow), and so is this
     * loop, by more than that heap can hold. Bug: after 64 high blocks of one size the 65th was returned, a
     * pointer above 8 TB, silently. Should the bound ever be reached the allocation fails, with a log line. */
    int i = 0;
    for (; tt_vm_low && i < 400000 && p && (uintptr_t)p >= VM_HOST_HI; i++) p = (size_t *)(zero ? calloc(1, total) : malloc(total));
    if (tt_vm_low && p && (uintptr_t)p >= VM_HOST_HI) {
        static int once;
        if (!__atomic_exchange_n(&once, 1, __ATOMIC_RELAXED)) tt_log("heap: malloc keeps returning blocks above 8 TB (%p, %zu bytes): the allocation fails\n", (void *)p, total);
        free(p);
        return NULL;
    }
    return p;
}
#define HEAP_LOW(p, total, zero) do { if (__builtin_expect((uintptr_t)(p) >= VM_HOST_HI, 0)) (p) = heap_low_retry((p), (total), (zero)); } while (0)
#else
#define HEAP_LOW(p, total, zero) do { } while (0)
#endif
static inline void *heap_alloc(size_t n, bool zero)
{
    if (__builtin_expect(n > (size_t)-1 - 16, 0)) return NULL;   /* (bug: n + 16 wrapped: a tiny block of "size" n) */
    size_t *p = (size_t *)(zero ? calloc(1, n + 16) : malloc(n + 16));
    HEAP_LOW(p, n + 16, zero);
    if (!p) return NULL;
    p[0] = n; p[1] = heap_magic(p + 2);
    return p + 2;
}
/* tt_peek_word: read one word that may not be mapped; false instead of a fault. The handles a
 * program passes to LocalFree, GlobalSize, HeapValidate & co. may be anything, and Windows fails
 * those calls instead of crashing. No cost when the read succeeds: the fault handlers (seh.cpp,
 * seh32.cpp) resume a fault at tt_peek_fault in tt_peek_fixup. */
__asm__(".pushsection .text\n.globl tt_peek_word\n.type tt_peek_word,@function\n.globl tt_peek_fault\n.globl tt_peek_fixup\n"
        "tt_peek_word:\n"
#ifdef __x86_64__
        "tt_peek_fault:\n    movq (%rdi), %rax\n    movq %rax, (%rsi)\n    movl $1, %eax\n    ret\n"
#else
        "    movl 4(%esp), %eax\n"
        "tt_peek_fault:\n    movl (%eax), %eax\n    movl 8(%esp), %edx\n    movl %eax, (%edx)\n    movl $1, %eax\n    ret\n"
#endif
        "tt_peek_fixup:\n    xorl %eax, %eax\n    ret\n.size tt_peek_word,.-tt_peek_word\n.popsection\n");
/* the same read inline, for HeapFree's hot path: the load's address and where to resume go into the
 * tt_peek_table section (PC-relative pairs) that the fault handlers search (tt_peek_resume) */
static inline __attribute__((always_inline)) bool peek_inline(const size_t *a, size_t *out)
{
    size_t v;
    __asm__ goto("1: mov (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=r"(v) : "r"(a) : : fault);
    *out = v;
    return true;
fault:
    return false;
}
static inline size_t *heap_hdr(void *p) { return (size_t *)p - 2; }
/* ---- private heaps: HeapCreate. The process heap is glibc's malloc (above). Bug (B3): HeapCreate without
 * HEAP_CREATE_ENABLE_EXECUTE returned a made-up handle and its blocks came from the process heap, so
 * HeapDestroy freed nothing (arena-style programs - create, allocate, destroy, repeat - grew until they ran
 * out of memory), a heap with a maximum size never filled up, and HeapWalk/HeapLock/GetProcessHeaps saw one
 * heap. Now every private heap owns segments of VirtualAlloc'd memory (PAGE_EXECUTE_READWRITE with
 * HEAP_CREATE_ENABLE_EXECUTE: Mono's JIT puts the code of dynamic methods there - Reflection.Emit,
 * Expression.Compile, Newtonsoft.Json's accessors in Unity games - and faulted when the flag was ignored),
 * and HeapDestroy releases them all at once.
 * Chunks are carved with boundary tags, dlmalloc's layout: an in-use chunk is [size, heap, n, magic] and
 * the block (32 bytes of header, 64-bit; 16, 32-bit), the low bits of size say whether it and the chunk
 * before it are in use; a free chunk keeps its list links in the block and its size in its last word, where
 * the next chunk finds it to merge. Free chunks sit in size bins (exact 16-byte classes below 1 KiB, four per
 * power of two above) with a bitmap of the non-empty ones, so an allocation is a bin pop, not a walk.
 * Small blocks freed are kept as they are, still marked in use with the magic cleared: first (< 2 KiB) in
 * the freeing thread's own cache for the heap it used last (no lock: the VS2005-2010 CRTs make every malloc
 * a HeapAlloc on a HeapCreate heap, and with one lock per heap four threads paid ~500 ns a pair), then in
 * the heap's fast lists (< 1 KiB, dlmalloc's fastbins); they are merged back when an allocation would otherwise need
 * a new segment. A segment that becomes free goes back, except one spare per heap (a JIT that compiles and
 * drops methods at a segment boundary would map and unmap a segment each time).
 * The heap's own header is the start of its first segment, which is 64 KiB aligned, as heap handles are on
 * Windows; that segment stays until HeapDestroy. HeapCreate commits it, of dwInitialSize at least, so a host
 * that refuses the memory fails HeapCreate there, as Windows does; with a dwMaximumSize the heap is that one
 * segment and does not grow: the maximum to the page less Windows' own header (~0x2C0 bytes) holds blocks,
 * and a block above Windows' limit for such a heap (just under 512 KiB, 32-bit; 1 MiB, 64-bit) fails. Blocks
 * keep the process heap's [size, magic] words before the user pointer, with a magic of their own, so
 * HeapSize/HeapFree/HeapReAlloc and the CRT's free/realloc/_msize take them through the same paths and every
 * block knows its heap. A handle is checked by a signature word read without a fault; HeapAlloc on the process
 * heap's handle never reads it. HEAP_NO_SERIALIZE is accepted, and the heap still serialises (one uncontended
 * lock: a program that breaks the flag's promise gets no corruption). HeapLock holds the heap's lock across
 * calls; the holder's own calls go through, and the thread caches stand aside while it is held. */
#define HEAP_CREATE_ENABLE_EXECUTE_ 0x40000
#define HEAP_GENERATE_EXCEPTIONS_ 0x4
struct xheap;
struct xchunk { size_t size; xheap *heap; };   /* then n and magic (in use) or the next link and 0 (free); the block */
struct xseg { xseg *next, *prev; size_t size; };   /* every segment starts with one; the first segment's is the heap's */
static const size_t XNBINS = 64 + 4 * (sizeof(size_t) * 8 - 10), XMAPW = (XNBINS + 63) / 64;
/* (h->lock is a no-suspend region like Titania's other plain mutexes: pthread_mutex_lock is tt_mutex_lock_ns,
 * titania.h; SuspendThread never stops a thread holding it. HeapLock takes it with the plain functions:
 * the program holds it across calls) */
struct xheap {
    xseg seg0;
    size_t sig;
    pthread_mutex_t lock;
    pthread_t owner; unsigned locks;   /* HeapLock: the holder and its count */
    unsigned gen;                      /* this heap's number: a thread cache of a heap gone before is dropped */
    xheap *next_heap, *prev_heap;      /* every private heap, oldest first (GetProcessHeaps), under heaps_lock */
    xseg *spare;
    size_t keep;
    DWORD flags;
    bool fixed;
    unsigned nfast;                    /* chunks in the fast lists */
    xchunk *given;                     /* chunks thread caches gave back: a chain pushed without the lock, taken in under it */
    uint64_t map[XMAPW];
    xchunk *bins[XNBINS];
    xchunk *fast[64];                  /* freed small chunks by size (16-byte classes): still "in use", magic 0 */
};
static const size_t XW = sizeof(size_t);
static const size_t XH_INUSE = 1, XH_PINUSE = 2, XH_FIRST = 4, XH_FLAGS = 15;
static const size_t XHDR = 4 * XW;                         /* [size, heap, n, magic]: the user block is 16-aligned */
static const size_t XMIN = (6 * XW + 15) & ~(size_t)15;    /* a free chunk: + the back link (in the block) and the size at its end */
static const size_t XSEG = 32, XFENCE = 16, XSEG_MIN = 1u << 20, XHEAP_HDR = (sizeof(xheap) + XW + 15) & ~(size_t)15;
static const size_t XFIXED_MAX = sizeof(void *) == 8 ? 0xFE000 : 0x7F000;   /* a fixed-size heap's blocks: "slightly less" than 1 MiB / 512 KiB */
static const size_t XWIN_HDR = 0x2C0;   /* what Windows' own heap header takes of a fixed heap's maximum */
static_assert(sizeof(xseg) + XW <= XSEG && XW <= XFENCE && XHEAP_HDR < 0x1000 && (XHDR & 15) == 0, "segment layout");
static inline size_t xheap_magic(const void *user) { return heap_magic(user) ^ (size_t)0x58484541ul; }
static inline size_t xheap_sig(const xheap *h) { return (size_t)0x5054484541504853ull ^ (size_t)(uintptr_t)h; }
static inline xchunk *xh_chunk(const void *user) { return (xchunk *)((uint8_t *)user - XHDR); }
static inline size_t &xh_word(xchunk *c, size_t i) { return ((size_t *)c)[i]; }
static inline size_t &xh_magic_of(xchunk *c) { return xh_word(c, 3); }
static inline xchunk *&xh_nextf(xchunk *c) { return ((xchunk **)c)[2]; }   /* free: the next chunk of its list */
static inline xchunk *&xh_prevf(xchunk *c) { return ((xchunk **)c)[4]; }   /* free, in a bin: the one before */
static inline size_t xh_csize(const xchunk *c) { return c->size & ~XH_FLAGS; }
static inline xchunk *xh_next(xchunk *c) { return (xchunk *)((uint8_t *)c + xh_csize(c)); }
static inline xchunk *xh_prev(xchunk *c) { return (xchunk *)((uint8_t *)c - ((size_t *)c)[-1]); }   /* when !PINUSE */
static inline xchunk *xh_first(xseg *s, xheap *h) { return (xchunk *)((uint8_t *)s + (s == &h->seg0 ? XHEAP_HDR : XSEG)); }
static inline xchunk *xh_fence(xseg *s) { return (xchunk *)((uint8_t *)s + s->size - XFENCE); }
static xheap *heaps_first, *heaps_last;   /* the private heaps, oldest first */
static pthread_mutex_t heaps_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned heaps_gen;
/* a private heap's handle: its 64 KiB aligned first segment with the signature in it; NULL for anything else
 * (the process heap's handle, a destroyed heap, an invented value: read without a fault) */
static inline xheap *xheap_lookup(HANDLE hh)
{
    if (!hh || ((uintptr_t)hh & 0xFFFF)) return NULL;
    xheap *h = (xheap *)hh;
    size_t w;
    return peek_inline(&h->sig, &w) && w == xheap_sig(h) ? h : NULL;
}
static inline xheap *xheap_of(HANDLE h) { return __builtin_expect(h == PROCESS_HEAP, 1) ? NULL : xheap_lookup(h); }
/* the heap's lock, unless this thread holds it by HeapLock: true when taken (xh_leave then releases it) */
static inline bool xh_enter(xheap *h)
{
    if (__atomic_load_n(&h->owner, __ATOMIC_RELAXED) == pthread_self()) return false;
    pthread_mutex_lock(&h->lock);
    return true;
}
static inline void xh_leave(xheap *h, bool taken) { if (taken) pthread_mutex_unlock(&h->lock); }
static inline unsigned xh_bin(size_t sz)
{
    if (sz < 1024) return (unsigned)(sz >> 4);
    unsigned lg = 63 - (unsigned)__builtin_clzll((unsigned long long)sz);
    return 64 + (lg - 10) * 4 + (unsigned)((sz >> (lg - 2)) & 3);
}
/* the first non-empty bin from b on, or -1 */
static inline int xh_next_bin(const xheap *h, unsigned b)
{
    if (b >= XNBINS) return -1;
    unsigned w = b / 64;
    uint64_t m = h->map[w] & (~0ull << (b % 64));
    while (!m) { if (++w >= XMAPW) return -1; m = h->map[w]; }
    return (int)(w * 64 + (unsigned)__builtin_ctzll(m));
}
/* a free chunk into its bin: its links, magic 0 (a stale pointer to it is no block), its size at its end */
static void xh_link(xheap *h, xchunk *c)
{
    size_t sz = xh_csize(c);
    unsigned b = xh_bin(sz);
    xh_magic_of(c) = 0;
    ((size_t *)((uint8_t *)c + sz))[-1] = sz;
    xh_prevf(c) = NULL; xh_nextf(c) = h->bins[b];
    if (h->bins[b]) xh_prevf(h->bins[b]) = c;
    h->bins[b] = c;
    h->map[b / 64] |= 1ull << (b % 64);
}
static void xh_unlink(xheap *h, xchunk *c)   /* (c's size as it was linked) */
{
    unsigned b = xh_bin(xh_csize(c));
    xchunk *n = xh_nextf(c), *p = xh_prevf(c);
    if (p) xh_nextf(p) = n;
    else if (!(h->bins[b] = n)) h->map[b / 64] &= ~(1ull << (b % 64));
    if (n) xh_prevf(n) = p;
}
/* a segment's one free chunk of `area` bytes and its fence (hdr: where the first chunk starts; the word
 * before it says how far that is, for the free of a first chunk) */
static xchunk *xh_format(xheap *h, xseg *s, size_t hdr, size_t area)
{
    xchunk *c = (xchunk *)((uint8_t *)s + hdr);
    ((size_t *)c)[-1] = hdr;
    c->size = area | XH_PINUSE | XH_FIRST;   /* nothing before it to merge with */
    xchunk *fence = xh_next(c);
    fence->size = XH_INUSE;   /* size 0, in use: nothing after it to merge with */
    xh_link(h, c);
    return c;
}
static inline DWORD xh_prot(DWORD flags) { return flags & HEAP_CREATE_ENABLE_EXECUTE_ ? 0x40 /* PAGE_EXECUTE_READWRITE */ : 0x04 /* PAGE_READWRITE */; }
/* a new segment with room for a chunk of `need` bytes: its one free chunk (lock held) */
static xchunk *xh_grow(xheap *h, size_t need)
{
    if (need > (size_t)-1 / 2 || h->fixed) return NULL;
    size_t want = need + XSEG + XFENCE, sz = (want + 0xFFFF) & ~(size_t)0xFFFF;
    if (sz < XSEG_MIN) sz = XSEG_MIN;
    xseg *s = (xseg *)tt_VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, xh_prot(h->flags));
    if (!s) return NULL;
    s->size = sz;   /* after the first segment, which stays the list's head */
    s->prev = &h->seg0; s->next = h->seg0.next;
    if (s->next) s->next->prev = s;
    h->seg0.next = s;
    return xh_format(h, s, XSEG, sz - XSEG - XFENCE);
}
/* an in-use chunk keeps `need` bytes; the rest, with a free chunk after it, becomes a free chunk */
static void xh_split(xheap *h, xchunk *c, size_t need)
{
    size_t csz = xh_csize(c);
    if (csz - need < XMIN) return;
    xchunk *nx = xh_next(c), *r = (xchunk *)((uint8_t *)c + need);
    size_t rsz = csz - need;
    if (!(nx->size & XH_INUSE)) { xh_unlink(h, nx); rsz += xh_csize(nx); }
    c->size = need | (c->size & XH_FLAGS);
    r->size = rsz | XH_PINUSE;
    xh_next(r)->size &= ~XH_PINUSE;
    xh_link(h, r);
}
static inline size_t xh_need(size_t n) { size_t need = (n + XHDR + 15) & ~(size_t)15; return need < XMIN ? XMIN : need; }

/* the thread caches: small chunks this thread freed, for the one heap it used last (gen tells a heap made
 * at the same address later from it). Taken and given without the lock; given back to the heap (its given
 * chain, xtc_flush) when the thread moves on to another heap for good, and when it ends. */
#define XTC_CLASSES 128   /* chunks below 2 KiB */
struct xh_tcache { xheap *h; unsigned gen, misses, total; xchunk *bin[XTC_CLASSES]; uint8_t n[XTC_CLASSES]; };
static __thread xh_tcache *xtc_p;   /* (allocated on first use: static TLS is tight) */
static pthread_key_t xtc_key;
static pthread_once_t xtc_once = PTHREAD_ONCE_INIT;
static inline unsigned xtc_cap(size_t sz) { return sz < 256 ? 16 : sz < 1024 ? 4 : 2; }
/* the cache back to its heap, if that heap is still the one it was (heaps_lock keeps HeapDestroy out
 * meanwhile); chunks of a heap gone are forgotten, their memory went with it. Never the heap's lock: the
 * chunks go onto its given chain with one CAS, and the heap takes them in under its lock (xh_take_given).
 * (Review 114 R1: waiting for the heap's lock under heaps_lock deadlocked against a HeapLock holder that
 * called HeapCreate, or waited for this thread to end.) */
static void xh_release(xheap *h, xchunk *c);
static void xtc_flush(xh_tcache *t)
{
    if (!t->total) return;
    pthread_mutex_lock(&heaps_lock);
    xheap *h = xheap_lookup((HANDLE)t->h);
    if (h && h->gen == t->gen) {
        xchunk *head = NULL, *tail = NULL;
        for (int i = 0; i < XTC_CLASSES; i++) {
            if (!t->bin[i]) continue;
            if (tail) xh_nextf(tail) = t->bin[i]; else head = t->bin[i];
            for (tail = t->bin[i]; xh_nextf(tail); tail = xh_nextf(tail)) {}
        }
        if (head) {
            xchunk *old = __atomic_load_n(&h->given, __ATOMIC_RELAXED);
            do xh_nextf(tail) = old;
            while (!__atomic_compare_exchange_n(&h->given, &old, head, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
    }
    pthread_mutex_unlock(&heaps_lock);
    memset(t->bin, 0, sizeof t->bin); memset(t->n, 0, sizeof t->n);
    t->total = 0;
}
static void xtc_thread_end(void *v) { xh_tcache *t = (xh_tcache *)v; xtc_flush(t); xtc_p = NULL; free(t); }
static void xtc_key_init(void) { pthread_key_create(&xtc_key, xtc_thread_end); }
/* make h this thread's cached heap: at once when the cache is empty, else after 64 frees in a row went
 * elsewhere (a thread that alternates between two heaps keeps its cache); NULL: not now */
__attribute__((noinline)) static xh_tcache *xtc_switch(xheap *h)
{
    xh_tcache *t = xtc_p;
    if (!t) {
        if (!(t = (xh_tcache *)calloc(1, sizeof *t))) return NULL;
        pthread_once(&xtc_once, xtc_key_init);
        pthread_setspecific(xtc_key, t);
        xtc_p = t;
    }
    if (t->total && t->h == h && t->gen != h->gen) xtc_flush(t);   /* (a heap gone, another at its address) */
    if (t->total && ++t->misses < 64) return NULL;
    xtc_flush(t);
    t->h = h; t->gen = h->gen; t->misses = 0;
    return t;
}
static inline xh_tcache *xtc_for(xheap *h) { xh_tcache *t = xtc_p; return t && t->h == h && t->gen == h->gen ? t : NULL; }

/* the chunks thread caches gave back, into the fast lists (or the bins, from 1 KiB) (lock held) */
__attribute__((noinline)) static void xh_take_given(xheap *h)
{
    xchunk *c = __atomic_exchange_n(&h->given, (xchunk *)NULL, __ATOMIC_ACQUIRE);
    for (xchunk *n; c; c = n) {
        n = xh_nextf(c);
        size_t sz = xh_csize(c);
        if (sz < 1024) { xh_nextf(c) = h->fast[sz >> 4]; h->fast[sz >> 4] = c; h->nfast++; }
        else { c->size &= ~XH_INUSE; xh_release(h, c); }
    }
}
static void xh_consolidate(xheap *h);
/* a chunk of `need` bytes from the heap itself, under its lock; NULL when there is no room */
__attribute__((noinline)) static xchunk *xh_take(xheap *h, size_t need)
{
    unsigned b = xh_bin(need);
    bool taken = xh_enter(h);
    xchunk *c = NULL;
    if (__atomic_load_n(&h->given, __ATOMIC_RELAXED)) xh_take_given(h);
    if (need < 1024 && (c = h->fast[need >> 4])) {   /* a freed chunk of this size, as it was */
        h->fast[need >> 4] = xh_nextf(c); h->nfast--;
        xh_leave(h, taken);
        return c;
    }
search:
    if (need >= 1024) { for (xchunk *x = h->bins[b]; x; x = xh_nextf(x)) if (xh_csize(x) >= need) { c = x; break; } }   /* a range of sizes */
    else c = h->bins[b];   /* one size */
    if (!c) { int nb = xh_next_bin(h, b + 1); if (nb >= 0) c = h->bins[nb]; }   /* every chunk there is bigger */
    if (!c && h->nfast) { xh_consolidate(h); goto search; }
    if (!c) c = xh_grow(h, need);
    if (!c) { xh_leave(h, taken); return NULL; }
    xh_unlink(h, c);
    if (h->spare && c == xh_first(h->spare, h)) h->spare = NULL;   /* the spare is in use again */
    c->size |= XH_INUSE; xh_next(c)->size |= XH_PINUSE;
    xh_split(h, c, need);
    c->heap = h;
    xh_leave(h, taken);
    return c;
}
static inline void *xh_alloc(xheap *h, size_t n, bool zero)
{
    if (__builtin_expect(n > (size_t)-1 / 4 || (h->fixed && n > XFIXED_MAX), 0)) return NULL;
    size_t need = xh_need(n);
    xchunk *c;
    xh_tcache *t;
    if (need < 16 * XTC_CLASSES && (t = xtc_for(h)) && (c = t->bin[need >> 4])
        && !__atomic_load_n(&h->owner, __ATOMIC_RELAXED)) {   /* this thread's cache; not while a HeapLock holds the heap */
        t->bin[need >> 4] = xh_nextf(c); t->n[need >> 4]--; t->total--;
    } else if (!(c = xh_take(h, need))) return NULL;
    uint8_t *p = (uint8_t *)c + XHDR;
    ((size_t *)p)[-2] = n; ((size_t *)p)[-1] = xheap_magic(p);
    if (zero) memset(p, 0, n);
    return p;
}
/* a chunk back into the bins, merged with free neighbours; an extra segment that empties goes back, but one
 * spare (lock held) */
static void xh_release(xheap *h, xchunk *c)
{
    size_t sz = xh_csize(c);
    xchunk *nx = xh_next(c);
    if (!(c->size & XH_PINUSE)) { xchunk *pv = xh_prev(c); xh_unlink(h, pv); sz += xh_csize(pv); c = pv; }
    if (!(nx->size & XH_INUSE)) { xh_unlink(h, nx); sz += xh_csize(nx); }
    c->size = sz | (c->size & (XH_PINUSE | XH_FIRST));
    nx = xh_next(c);
    nx->size &= ~XH_PINUSE;
    bool empty = (c->size & XH_FIRST) && !xh_csize(nx);
    xseg *s = empty ? (xseg *)((uint8_t *)c - ((size_t *)c)[-1]) : NULL;
    if (s == &h->seg0) s = NULL;   /* the heap's own segment stays */
    if (s && (h->spare || s->size > h->keep)) {
        s->prev->next = s->next;
        if (s->next) s->next->prev = s->prev;
        tt_VirtualFree(s, 0, MEM_RELEASE);
    } else {
        if (s) h->spare = s;
        xh_link(h, c);
    }
}
/* the fast lists into the bins: when an allocation finds no free chunk, for HeapCompact, HeapValidate, HeapWalk (lock held) */
static void xh_consolidate(xheap *h)
{
    if (__atomic_load_n(&h->given, __ATOMIC_RELAXED)) xh_take_given(h);
    for (int i = 0; i < 64 && h->nfast; i++)
        for (xchunk *c = h->fast[i], *n; c; c = n) { n = xh_nextf(c); h->nfast--; c->size &= ~XH_INUSE; xh_release(h, c); }
    memset(h->fast, 0, sizeof h->fast);
    h->nfast = 0;
}
__attribute__((noinline)) static void xh_free_locked(xheap *h, xchunk *c, size_t sz)
{
    bool taken = xh_enter(h);
    if (sz < 1024) { xh_nextf(c) = h->fast[sz >> 4]; h->fast[sz >> 4] = c; h->nfast++; }
    else { c->size &= ~XH_INUSE; xh_release(h, c); }
    xh_leave(h, taken);
}
static inline void xh_free(void *p)
{
    xchunk *c = xh_chunk(p);
    xheap *h = c->heap;
    size_t sz = xh_csize(c);
    ((size_t *)p)[-1] = 0;   /* the magic goes: a second free is refused */
    xh_tcache *t;
    if (sz < 16 * XTC_CLASSES && !h->fixed && !__atomic_load_n(&h->owner, __ATOMIC_RELAXED)
        && ((t = xtc_for(h)) || (t = xtc_switch(h))) && t->n[sz >> 4] < xtc_cap(sz)) {
        xh_nextf(c) = t->bin[sz >> 4]; t->bin[sz >> 4] = c; t->n[sz >> 4]++; t->total++; t->misses = 0;
        return;
    }
    xh_free_locked(h, c, sz);
}
/* resize without moving: shrink, or grow into a free chunk after it */
static bool xh_resize_in_place(void *p, size_t n)
{
    if (n > (size_t)-1 / 4) return false;
    xchunk *c = xh_chunk(p);
    xheap *h = c->heap;
    if (h->fixed && n > XFIXED_MAX) return false;
    size_t need = xh_need(n);
    bool taken = xh_enter(h);
    if (need > xh_csize(c)) {
        xchunk *nx = xh_next(c);
        if ((nx->size & XH_INUSE) && xh_csize(nx) && !xh_magic_of(nx)) {   /* freed: in this thread's cache or a fast list */
            size_t k = xh_csize(nx) >> 4;
            if (xh_tcache *t = xtc_for(h); t && k < XTC_CLASSES)
                for (xchunk **pp = &t->bin[k]; *pp; pp = &xh_nextf(*pp))
                    if (*pp == nx) { *pp = xh_nextf(nx); t->n[k]--; t->total--; nx->size &= ~XH_INUSE; xh_release(h, nx); break; }
            if (nx == xh_next(c) && (nx->size & XH_INUSE) && (h->nfast || __atomic_load_n(&h->given, __ATOMIC_RELAXED))) xh_consolidate(h);
            nx = xh_next(c);
        }
        if ((nx->size & XH_INUSE) || xh_csize(c) + xh_csize(nx) < need) { xh_leave(h, taken); return false; }
        xh_unlink(h, nx);
        c->size = (xh_csize(c) + xh_csize(nx)) | (c->size & XH_FLAGS);
        xh_next(c)->size |= XH_PINUSE;
    }
    xh_split(h, c, need);
    ((size_t *)p)[-2] = n;
    xh_leave(h, taken);
    return true;
}
/* HeapCreate: NULL with the error set */
static HANDLE xheap_create(DWORD flags, SIZE_T initial, SIZE_T maximum)
{
    if (maximum && maximum < initial) maximum = initial;   /* as Windows (RtlCreateHeap) */
    size_t first = maximum ? maximum : initial;
    if (first > tt_max_app_address() / 2) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    size_t area, sz;
    if (maximum) {   /* a fixed heap: the maximum to the page, less Windows' header, holds blocks */
        size_t m = (maximum + 0xFFF) & ~(size_t)0xFFF;
        area = m > XWIN_HDR + XMIN ? (m - XWIN_HDR) & ~(size_t)15 : XMIN;
        sz = (XHEAP_HDR + area + XFENCE + 0xFFF) & ~(size_t)0xFFF;
    } else {         /* a growable one: the initial size besides the header, 1 MiB at least */
        sz = (first + XHEAP_HDR + XFENCE + XMIN + 0xFFFF) & ~(size_t)0xFFFF;
        if (sz < XSEG_MIN) sz = XSEG_MIN;
        area = sz - XHEAP_HDR - XFENCE;
    }
    xheap *h = (xheap *)tt_VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, xh_prot(flags));
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    /* (fresh memory: every field is zero) */
    pthread_mutex_init(&h->lock, NULL);
    h->flags = flags; h->fixed = maximum != 0;
    h->seg0.size = XHEAP_HDR + area + XFENCE;   /* (a fixed heap's segment may be mapped a little longer) */
    h->keep = sz;   /* the first segment's size: an empty segment up to it may stay as the spare */
    xh_format(h, &h->seg0, XHEAP_HDR, area);
    pthread_mutex_lock(&heaps_lock);
    h->gen = ++heaps_gen;
    h->prev_heap = heaps_last;
    if (heaps_last) heaps_last->next_heap = h; else heaps_first = h;
    heaps_last = h;
    __atomic_store_n(&h->sig, xheap_sig(h), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&heaps_lock);
    return (HANDLE)h;
}
/* (under heaps_lock all the way: a thread giving its cache back meanwhile sees the heap whole or gone) */
static void xheap_destroy(xheap *h)
{
    pthread_mutex_lock(&heaps_lock);
    __atomic_store_n(&h->sig, (size_t)0, __ATOMIC_RELEASE);
    if (h->prev_heap) h->prev_heap->next_heap = h->next_heap; else heaps_first = h->next_heap;
    if (h->next_heap) h->next_heap->prev_heap = h->prev_heap; else heaps_last = h->prev_heap;
    for (xseg *s = h->seg0.next, *n; s; s = n) { n = s->next; tt_VirtualFree(s, 0, MEM_RELEASE); }
    pthread_mutex_destroy(&h->lock);
    tt_VirtualFree(h, 0, MEM_RELEASE);   /* the heap itself */
    pthread_mutex_unlock(&heaps_lock);
    if (xh_tcache *t = xtc_p; t && t->h == h) { memset(t->bin, 0, sizeof t->bin); memset(t->n, 0, sizeof t->n); t->total = 0; t->h = NULL; }
}
/* the whole heap, chunk by chunk: sizes, boundary tags, fences, block magics (lock held) */
static bool xh_check(xheap *h)
{
    for (xseg *s = &h->seg0; s; s = s->next) {
        xchunk *c = xh_first(s, h), *end = xh_fence(s);
        bool prev_used = true;
        while (c != end) {
            size_t sz = xh_csize(c);
            if (sz < XMIN || (sz & 15) || (uint8_t *)c + sz > (uint8_t *)end) return false;
            if (!(c->size & XH_PINUSE) != !prev_used) return false;
            bool used = c->size & XH_INUSE;
            size_t mg = xh_magic_of(c);
            if (used && (c->heap != h || (mg != xheap_magic((uint8_t *)c + XHDR) && (mg || sz >= 16 * XTC_CLASSES)))) return false;   /* (magic 0: cached or in a fast list) */
            if (!used && (!prev_used || mg || ((size_t *)((uint8_t *)c + sz))[-1] != sz)) return false;   /* (two free chunks in a row: not merged) */
            prev_used = used;
            c = xh_next(c);
        }
        if (!(c->size & XH_INUSE) || xh_csize(c) || !(c->size & XH_PINUSE) != !prev_used) return false;
    }
    return true;
}
/* the segment that holds address a (lock held) */
static xseg *xh_seg_of(xheap *h, const void *a)
{
    for (xseg *s = &h->seg0; s; s = s->next) if ((uintptr_t)a - (uintptr_t)s < s->size) return s;
    return NULL;
}
extern "C" const int32_t __start_tt_peek_table[], __stop_tt_peek_table[];
/* a fault at one of the inline reads: where to resume, or 0 (async-signal-safe) */
extern "C" uintptr_t tt_peek_resume(uintptr_t pc)
{
    for (const int32_t *e = __start_tt_peek_table; e < __stop_tt_peek_table; e += 2)
        if ((uintptr_t)e + e[0] == pc) return (uintptr_t)(e + 1) + e[1];
    return 0;
}
/* What a pointer handed to HeapFree & co. is. Windows' heap validates the block and fails the call
 * (FALSE, ERROR_INVALID_PARAMETER) for a pointer that is none of its blocks, a block freed before, a
 * pointer into the middle of one; an address with nothing mapped is ERROR_NOACCESS. All checks are
 * O(1) reads that cannot fault (tt_peek_word); our own blocks cost one read and a compare.
 * Besides our blocks, a block from glibc's malloc (Titania code that hands out malloc memory) is
 * accepted when its chunk header is consistent: free() of anything else would abort the process
 * (glibc's "free(): invalid pointer", "double free detected in tcache") or corrupt the heap. */
enum heap_kind { HEAP_OURS, HEAP_GLIBC, HEAP_BAD, HEAP_NOACCESS, HEAP_PRIVATE };
static inline bool heap_owned(const void *p) { size_t w; return tt_peek_word((const size_t *)p - 1, &w) && w == heap_magic(p); }
/* glibc's tcache key (glibc >= 2.29 marks a block in a tcache with it, next to the free-list link):
 * learnt once from a block freed here; 0 = unknown */
static size_t glibc_tcache_key(void)
{
    static size_t key; static int state;   /* 0 unknown, 1 learning/learnt */
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) == 2) return key;
    int expect = 0;
    if (!__atomic_compare_exchange_n(&state, &expect, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return expect == 2 ? key : 0;
    void *q = malloc(24);
    uintptr_t qa = (uintptr_t)q;
    free(q);
    __asm__ volatile("" : "+r"(qa));   /* an address only: reading the freed word is a plain load */
    size_t w = 0;
    if (qa && tt_peek_word((const size_t *)qa + 1, &w)) key = w;
    __atomic_store_n(&state, 2, __ATOMIC_RELEASE);
    return key;
}
__attribute__((noinline)) static heap_kind glibc_chunk(const void *p, size_t w)
{
    const size_t SZ = sizeof(size_t);
    size_t sz = w & ~(size_t)7, v;
    if ((uintptr_t)p & 15) return HEAP_BAD;
    if (w & 2) {   /* an mmapped chunk: page-aligned at both ends, as glibc's munmap_chunk checks */
        size_t prev;
        if (w & 4 || !tt_peek_word((const size_t *)p - 2, &prev)) return HEAP_BAD;
        uintptr_t chunk = (uintptr_t)p - 2 * SZ;
        if (((chunk - prev) & 4095) || ((prev + sz) & 4095) || sz < 4096) return HEAP_BAD;
        return HEAP_GLIBC;
    }
    if (sz < 4 * SZ || (sz & 15) || (uint64_t)sz > ((uint64_t)1 << (SZ == 8 ? 40 : 30))) return HEAP_BAD;
    /* the next chunk says this one is in use */
    if (!tt_peek_word((const size_t *)((uintptr_t)p - 2 * SZ + sz) + 1, &v) || !(v & 1) || !(v & ~(size_t)7)) return HEAP_BAD;
    /* freed into a tcache already: a double free glibc would abort on */
    size_t key = glibc_tcache_key();
    if (key && tt_peek_word((const size_t *)p + 1, &v) && v == key) return HEAP_BAD;
    return HEAP_GLIBC;
}
static inline heap_kind heap_classify(const void *p)
{
    size_t w;
    if (__builtin_expect(!peek_inline((const size_t *)p - 1, &w), 0)) return HEAP_NOACCESS;
    if (__builtin_expect(w == heap_magic(p), 1)) return HEAP_OURS;
    if (w == xheap_magic(p)) return HEAP_PRIVATE;
    return glibc_chunk(p, w);
}
static DWORD heap_kind_error(heap_kind k) { return k == HEAP_NOACCESS ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER; }
void *tt_heap_alloc(size_t n, bool zero) { return heap_alloc(n, zero); }
/* free a block: 0, or the error (ERROR_INVALID_PARAMETER, ERROR_NOACCESS) for a pointer that is no
 * live block (Unity calls LocalFree(argv + 1) on the CommandLineToArgvW result; double frees) */
__attribute__((noinline)) static DWORD heap_free_other(void *p, heap_kind k)
{
    if (k == HEAP_GLIBC) { free(p); return 0; }
    if (k == HEAP_PRIVATE) { xh_free(p); return 0; }
    static int warned;
    if (warned++ < 3) TT_TRACE("free of an invalid heap pointer %p refused\n", p);
    return heap_kind_error(k);
}
static inline DWORD heap_free_status(void *p)
{
    if (!p) return 0;
    heap_kind k = heap_classify(p);
    if (__builtin_expect(k == HEAP_OURS, 1)) { heap_hdr(p)[1] = 0; free(heap_hdr(p)); return 0; }   /* clearing the magic catches double frees */
    return heap_free_other(p, k);
}
bool tt_heap_free_checked(void *p) { return !heap_free_status(p); }
void tt_heap_free(void *p) { heap_free_status(p); }
/* the block's size; (size_t)-1 for a pointer that is no block */
size_t tt_heap_size(const void *p)
{
    if (!p) return 0;
    heap_kind k = heap_classify(p);
    if (k == HEAP_OURS || k == HEAP_PRIVATE) return ((const size_t *)p)[-2];
    return k == HEAP_GLIBC ? malloc_usable_size((void *)p) : (size_t)-1;
}
/* resize one of our blocks without moving it: shrinking always works, growing while glibc's
 * chunk has room (HEAP_REALLOC_IN_PLACE_ONLY; LocalReAlloc of a fixed or locked block) */
bool tt_heap_resize_in_place(void *p, size_t n)
{
    if (p && heap_classify(p) == HEAP_PRIVATE) return xh_resize_in_place(p, n);
    if (!p || !heap_owned(p) || n > (size_t)-1 - 16) return false;
    if (n > heap_hdr(p)[0] && n + 16 > malloc_usable_size(heap_hdr(p))) return false;
    heap_hdr(p)[0] = n;
    return true;
}
/* NULL with *err set for a pointer that is no block (the block stays as it was) */
static void *heap_realloc_status(void *p, size_t n, bool zero_new, DWORD *err)
{
    *err = 0;
    if (!p) return heap_alloc(n, zero_new);
    heap_kind k = heap_classify(p);
    if (k == HEAP_BAD || k == HEAP_NOACCESS) { *err = heap_kind_error(k); return NULL; }
    if (k == HEAP_GLIBC) {                                          /* migrate a glibc block into the heap */
        size_t old = malloc_usable_size(p);
        void *q = heap_alloc(n, zero_new);
        if (q) { memcpy(q, p, old < n ? old : n); free(p); }
        return q;
    }
    if (k == HEAP_PRIVATE) {                                           /* stays in its private heap */
        size_t old = heap_hdr(p)[0];
        if (xh_resize_in_place(p, n)) { if (zero_new && n > old) memset((uint8_t *)p + old, 0, n - old); return p; }
        void *q = xh_alloc(xh_chunk(p)->heap, n, zero_new);
        if (q) { memcpy(q, p, old < n ? old : n); xh_free(p); }
        return q;
    }
    if (__builtin_expect(n > (size_t)-1 - 16, 0)) return NULL;
    size_t old = heap_hdr(p)[0];
    size_t *q = (size_t *)realloc(heap_hdr(p), n + 16);
    if (!q) return NULL;
#ifdef __x86_64__
    if (__builtin_expect((uintptr_t)q >= VM_HOST_HI && tt_vm_low, 0)) {   /* moved to a block above 8 TB: see heap_low_retry */
        size_t *l = heap_low_retry((size_t *)malloc(n + 16), n + 16, false);
        if (l) { memcpy(l, q, (old < n ? old : n) + 16); q = l; }   /* (the high block is kept, not freed: see heap_low_retry) */
        else {   /* no low block: realloc has moved the data already, so the high block is what there is. Said, not silent. */
            static int once;
            if (!__atomic_exchange_n(&once, 1, __ATOMIC_RELAXED)) tt_log("heap: HeapReAlloc returns a block above 8 TB (%p): no memory below it\n", (void *)q);
        }
    }
#endif
    q[0] = n; q[1] = heap_magic(q + 2);
    if (zero_new && n > old) memset((uint8_t *)(q + 2) + old, 0, n - old);
    return q + 2;
}
void *tt_heap_realloc(void *p, size_t n, bool zero_new) { DWORD e; return heap_realloc_status(p, n, zero_new, &e); }

static WINAPI HANDLE tt_GetProcessHeap(void) { return PROCESS_HEAP; }
static WINAPI HANDLE tt_HeapCreate(DWORD f, SIZE_T i, SIZE_T m) { return xheap_create(f, i, m); }
/* Windows (RtlDestroyHeap): the process heap cannot go; another handle that is no heap (one destroyed
 * before, too) fails with ERROR_INVALID_HANDLE. Bug: TRUE for anything */
static WINAPI BOOL tt_HeapDestroy(HANDLE h)
{
    xheap *x = xheap_of(h);
    if (!x) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    xheap_destroy(x);
    return TRUE;
}
extern bool tt_proton_heap_zero, tt_proton_force_laa;
/* a handle other than the process heap's: a private heap, else (as before) the process heap */
/* a failed HeapAlloc/HeapReAlloc (no memory): ERROR_NOT_ENOUGH_MEMORY, and with HEAP_GENERATE_EXCEPTIONS (the call's
 * flags or the heap's) STATUS_NO_MEMORY raised, as RtlAllocateHeap does. Bug: the flag was ignored, which
 * mattered once fixed-size heaps could fill up */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
__attribute__((noinline, cold)) static void heap_no_memory(HANDLE h, DWORD flags)
{
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    if (xheap *x = xheap_of(h)) flags |= x->flags;
    if (flags & HEAP_GENERATE_EXCEPTIONS_) tt_RaiseException(0xC0000017 /* STATUS_NO_MEMORY */, 1 /* EXCEPTION_NONCONTINUABLE */, 0, NULL);
}
__attribute__((noinline)) static void *heap_alloc_other(HANDLE h, size_t n, bool zero)
{
    xheap *x = xheap_lookup(h);
    return x ? xh_alloc(x, n, zero) : heap_alloc(n, zero);
}
static WINAPI void *tt_HeapAlloc(HANDLE h, DWORD flags, SIZE_T n)
{
    bool zero = (flags & HEAP_ZERO_MEMORY) || tt_proton_heap_zero;
    void *p = __builtin_expect(h == PROCESS_HEAP, 1) ? heap_alloc(n, zero) : heap_alloc_other(h, n, zero);
    if (__builtin_expect(!p, 0)) heap_no_memory(h, flags);
    return p;
}
static WINAPI BOOL tt_HeapFree(HANDLE h, DWORD f, void *p) { (void)h; (void)f; DWORD e = heap_free_status(p); if (__builtin_expect(!e, 1)) return TRUE; tt_set_last_error(e); return FALSE; }
/* (the block says its heap: the size is right whichever heap handle comes with it, as the process heap's
 * functions have always taken private blocks) */
static WINAPI SIZE_T tt_HeapSize(HANDLE h, DWORD f, const void *p)
{
    (void)h; (void)f;
    if (!p) return (SIZE_T)-1;
    heap_kind k = heap_classify(p);
    if (k == HEAP_BAD || k == HEAP_NOACCESS) { tt_set_last_error(heap_kind_error(k)); return (SIZE_T)-1; }
    return tt_heap_size(p);
}
static WINAPI void *tt_HeapReAlloc(HANDLE h, DWORD flags, void *p, SIZE_T n)
{
    if (!p) return tt_HeapAlloc(h, flags, n);
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) {
        heap_kind k = heap_classify(p);
        if (k == HEAP_BAD || k == HEAP_NOACCESS) { tt_set_last_error(heap_kind_error(k)); return NULL; }
        size_t old = k == HEAP_OURS || k == HEAP_PRIVATE ? heap_hdr(p)[0] : 0;
        if (tt_heap_resize_in_place(p, n)) { if ((flags & HEAP_ZERO_MEMORY) && n > old) memset((uint8_t *)p + old, 0, n - old); return p; }
        heap_no_memory(h, flags); return NULL;
    }
    DWORD e;
    void *q = heap_realloc_status(p, n, flags & HEAP_ZERO_MEMORY, &e);
    if (!q) { if (e) tt_set_last_error(e); else heap_no_memory(h, flags); }
    return q;
}
/* HeapValidate: the whole heap (NULL), or one block of that heap: FALSE for anything that is not one,
 * unmapped addresses included (ERROR_NOACCESS), a block of another heap too (Windows checks the block
 * against the heap's segments; bug: any heap's block passed for every heap), and for a handle that is
 * no heap */
static WINAPI BOOL tt_HeapValidate(HANDLE h, DWORD f, const void *p)
{
    (void)f; size_t w;
    xheap *x = xheap_of(h);
    if (!x && h != PROCESS_HEAP) return FALSE;
    if (!p) {
        if (!x) return TRUE;
        bool taken = xh_enter(x);
        xh_consolidate(x);
        bool ok = xh_check(x);
        xh_leave(x, taken);
        return ok;
    }
    if (!tt_peek_word((const size_t *)p - 1, &w)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!x) return ((uintptr_t)p & (sizeof(void *) - 1)) == 0 && w == heap_magic(p);
    size_t hw;   /* (the heap word too, without a fault: a forged pointer can carry a matching magic) */
    return ((uintptr_t)p & 15) == 0 && w == xheap_magic(p) && tt_peek_word((const size_t *)&xh_chunk(p)->heap, &hw) && hw == (size_t)(uintptr_t)x;
}
static WINAPI BOOL tt_HeapSetInformation(HANDLE h, int c, void *i, SIZE_T l) { (void)h; (void)c; (void)i; (void)l; return TRUE; }
/* (a no-suspend region: malloc_trim works through every arena under its lock, inside libc all the while; a stop
 * requested meanwhile is taken when it returns, instead of the suspender asking again until it does).
 * A private heap: its largest free block (its empty extra segments went back when they emptied) */
static WINAPI SIZE_T tt_HeapCompact(HANDLE h, DWORD f)
{
    (void)f;
    if (xheap *x = xheap_of(h)) {
        size_t best = 0;
        bool taken = xh_enter(x);
        xh_consolidate(x);
        for (int b = xh_next_bin(x, 0); b >= 0; b = xh_next_bin(x, (unsigned)b + 1))
            for (xchunk *c = x->bins[b]; c; c = xh_nextf(c)) if (xh_csize(c) > best) best = xh_csize(c);
        xh_leave(x, taken);
        return best > XHDR ? best - XHDR : 0;
    }
    tt_nosuspend_enter(); malloc_trim(0); tt_nosuspend_leave(); return 1 << 20;
}
/* the process heap, then the private heaps, oldest first; only when all fit (RtlGetProcessHeaps). Bug: one */
static WINAPI DWORD tt_GetProcessHeaps(DWORD n, HANDLE *hs)
{
    pthread_mutex_lock(&heaps_lock);
    DWORD total = 1;
    for (xheap *x = heaps_first; x; x = x->next_heap) total++;
    if (hs && total <= n) {
        *hs++ = PROCESS_HEAP;
        for (xheap *x = heaps_first; x; x = x->next_heap) *hs++ = (HANDLE)x;
    }
    pthread_mutex_unlock(&heaps_lock);
    return total;
}
/* HeapLock: a private heap's lock, held until HeapUnlock (nested on one thread); the holder's own heap calls go
 * through, other threads' wait. (The process heap is glibc's: it has no lock a program can hold.) */
static WINAPI BOOL tt_HeapLock(HANDLE h)
{
    xheap *x = xheap_of(h);
    if (!x) { if (h == PROCESS_HEAP) return TRUE; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_t me = pthread_self();
    if (__atomic_load_n(&x->owner, __ATOMIC_RELAXED) == me) { x->locks++; return TRUE; }
    tt_mutex_lock_plain(&x->lock);
    __atomic_store_n(&x->owner, me, __ATOMIC_RELAXED);
    x->locks = 1;
    return TRUE;
}
static WINAPI BOOL tt_HeapUnlock(HANDLE h)
{
    xheap *x = xheap_of(h);
    if (!x) { if (h == PROCESS_HEAP) return TRUE; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (__atomic_load_n(&x->owner, __ATOMIC_RELAXED) != pthread_self()) { tt_set_last_error(ERROR_NOT_OWNER); return FALSE; }
    if (--x->locks) return TRUE;
    __atomic_store_n(&x->owner, (pthread_t)0, __ATOMIC_RELAXED);
    tt_mutex_unlock_plain(&x->lock);
    return TRUE;
}
/* HeapWalk: a private heap's segments (a PROCESS_HEAP_REGION entry each: lpData the segment, cbData its header,
 * the chunk area in Region) and their blocks, busy and free, in address order; then ERROR_NO_MORE_ITEMS. The
 * entry passed back says where the walk is. The process heap is glibc's, with no entry list: its walk ends at once. */
struct PROCESS_HEAP_ENTRY_ {
    void *lpData; DWORD cbData; BYTE cbOverhead, iRegionIndex; WORD wFlags;
    union { struct { HANDLE hMem; DWORD dwReserved[3]; } Block; struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region; };
};
#define PROCESS_HEAP_REGION_ 1
#define PROCESS_HEAP_ENTRY_BUSY_ 4
static void xh_walk_region(xheap *h, xseg *s, BYTE idx, PROCESS_HEAP_ENTRY_ *e)
{
    xchunk *c = xh_first(s, h);
    e->lpData = s; e->cbData = (DWORD)((uint8_t *)c - (uint8_t *)s); e->cbOverhead = 0; e->iRegionIndex = idx;
    e->wFlags = PROCESS_HEAP_REGION_;
    e->Region.dwCommittedSize = (DWORD)s->size; e->Region.dwUnCommittedSize = 0;
    e->Region.lpFirstBlock = (uint8_t *)c + XHDR; e->Region.lpLastBlock = xh_fence(s);
}
static void xh_walk_block(xchunk *c, BYTE idx, PROCESS_HEAP_ENTRY_ *e)
{
    uint8_t *p = (uint8_t *)c + XHDR;
    size_t csz = xh_csize(c);
    bool busy = (c->size & XH_INUSE) && ((size_t *)p)[-1];   /* (magic 0: freed into a fast list) */
    size_t n = busy ? ((size_t *)p)[-2] : csz - XHDR;
    e->lpData = p; e->cbData = (DWORD)n; e->cbOverhead = (BYTE)(csz - n > 255 ? 255 : csz - n); e->iRegionIndex = idx;
    e->wFlags = busy ? PROCESS_HEAP_ENTRY_BUSY_ : 0;
    memset(&e->Block, 0, sizeof e->Block);
}
static WINAPI BOOL tt_HeapWalk(HANDLE heap, PROCESS_HEAP_ENTRY_ *e)
{
    if (!e) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    xheap *h = xheap_of(heap);
    if (!h) {
        if (heap != PROCESS_HEAP) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    bool taken = xh_enter(h);
    DWORD err = 0;
    if (!e->lpData) { xh_consolidate(h); xh_walk_region(h, &h->seg0, 0, e); }
    else if (xseg *s = xh_seg_of(h, e->lpData)) {
        BYTE idx = 0;
        for (xseg *t = &h->seg0; t != s; t = t->next) idx++;
        xchunk *c = (e->wFlags & PROCESS_HEAP_REGION_) ? xh_first(s, h) : xh_next(xh_chunk(e->lpData));
        if (!(e->wFlags & PROCESS_HEAP_REGION_) && ((uint8_t *)c <= (uint8_t *)e->lpData || c > xh_fence(s))) err = ERROR_INVALID_PARAMETER;   /* no block of ours */
        else if (c != xh_fence(s)) xh_walk_block(c, idx, e);
        else if (s->next) xh_walk_region(h, s->next, (BYTE)(idx + 1), e);
        else err = ERROR_NO_MORE_ITEMS;
    } else err = ERROR_INVALID_PARAMETER;
    xh_leave(h, taken);
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
static WINAPI void *tt_RtlAllocateHeap(HANDLE h, ULONG f, SIZE_T n) { return tt_HeapAlloc(h, f, n); }
static WINAPI BOOLEAN tt_RtlFreeHeap(HANDLE h, ULONG f, void *p) { return (BOOLEAN)tt_HeapFree(h, f, p); }
static WINAPI void *tt_RtlReAllocateHeap(HANDLE h, ULONG f, void *p, SIZE_T n) { return tt_HeapReAlloc(h, f, p, n); }
static WINAPI SIZE_T tt_RtlSizeHeap(HANDLE h, ULONG f, const void *p) { return tt_HeapSize(h, f, p); }

/* ---- LocalAlloc / GlobalAlloc: fixed blocks and moveable handles (one implementation, as on Windows,
 * where Global* forwards to Local*). A fixed block's handle is its pointer. A moveable block
 * (LMEM_MOVEABLE) gets an entry in a handle table: the handle is the address of the entry's pointer
 * field, so it is never aligned like a heap pointer (handle % (2 * sizeof(void *)) == sizeof(void *),
 * the layout programs see on Windows and Wine's kernelbase/memory.c). The entry holds the lock count,
 * the flags and the block, which may move in LocalReAlloc while the handle keeps its value; a
 * zero-sized moveable block is "discarded" (no memory, LocalLock fails with ERROR_DISCARDED).
 * Handles are validated against the table, so a freed or invented handle fails with
 * ERROR_INVALID_HANDLE instead of touching memory; freed entries are reused only after every fresh
 * one has been handed out, and then oldest first, so a stale handle stays invalid as long as possible. */
#define LMEM_MOVEABLE_ 0x0002
#define LMEM_ZEROINIT_ 0x0040
#define LMEM_MODIFY_ 0x0080
#define LMEM_DISCARDABLE_ 0x0F00
#define GMEM_DISCARDABLE_ 0x0100
#define GMEM_DDESHARE_ 0x2000
#define GMEM_DISCARDED_ 0x4000
#define GMEM_INVALID_HANDLE_ 0x8000
#define ERROR_NOT_LOCKED_ 158
#define ERROR_DISCARDED_ 157
enum { MEM_USED = 1, MEM_MOVEABLE = 2, MEM_DISCARDABLE = 4, MEM_DISCARDED = 8, MEM_DDESHARE = 0x8000 };
struct mem_entry {
    union { struct { uint16_t flags; uint8_t lock; }; mem_entry *next_free; };   /* a free entry's link is aligned: MEM_USED clear */
    void *ptr;
};
static_assert(sizeof(mem_entry) == 2 * sizeof(void *), "handles rely on the entry layout");
#define MEM_HANDLES ((size_t)0x10000)   /* as many as Windows has: the next LocalAlloc fails */
static mem_entry *mem_entries, *mem_fresh, *mem_free_head, *mem_free_tail;   /* guarded by mem_handle_lock */
static pthread_mutex_t mem_handle_lock = PTHREAD_MUTEX_INITIALIZER;
static inline void mem_handles_enter(void) { tt_nosuspend_enter(); pthread_mutex_lock(&mem_handle_lock); }
static inline void mem_handles_leave(void) { pthread_mutex_unlock(&mem_handle_lock); tt_nosuspend_leave(); }

/* could h be a moveable handle (by its alignment)? Fixed pointers never are. */
static inline bool mem_handle_shaped(const void *h) { return ((uintptr_t)h & (2 * sizeof(void *) - 1)) == sizeof(void *); }
/* or a fixed block's pointer? (anything else is neither) */
static inline bool mem_ptr_shaped(const void *h) { return ((uintptr_t)h & (2 * sizeof(void *) - 1)) == 0; }
/* the entry of a valid moveable handle, else NULL; call with the lock held */
static inline mem_entry *mem_from_handle(const void *h)
{
    if (!mem_handle_shaped(h)) return NULL;
    mem_entry *m = (mem_entry *)((char *)h - offsetof(mem_entry, ptr));
    mem_entry *base = mem_entries;
    if (!base || m < base || m >= mem_fresh) return NULL;
    return (m->flags & MEM_USED) ? m : NULL;
}
/* a fixed block: one of ours (the header vouches for it), or a plausible glibc block as
 * tt_heap_free_checked accepts; anything else is not a handle */
static inline bool mem_fixed_valid(const void *p)
{
    size_t w;
    if (!mem_ptr_shaped(p) || (uintptr_t)p < 0x10000 || !tt_peek_word((const size_t *)p - 1, &w)) return false;
    if (w == heap_magic(p) || w == xheap_magic(p)) return true;   /* (a private heap's block too) */
    size_t sz = w & ~(size_t)7;
    return !((uintptr_t)p & 15) && sz >= 32 && (uint64_t)sz <= ((uint64_t)1 << 40);
}
/* block -> entry, for LocalHandle/GlobalHandle (windowsx.h's GlobalUnlockPtr/GlobalFreePtr call it
 * every time): open addressing with linear probing, at most half full (65536 entries in 131072
 * slots), deletion by shifting the cluster back. Entries are told apart by identity: two may name
 * the same address after a program freed a moveable block's memory behind its handle's back. */
#define MEM_HASH_SLOTS ((size_t)2 * MEM_HANDLES)
static mem_entry *mem_hash[MEM_HASH_SLOTS];
static inline size_t mem_hash_of(const void *p) { return (size_t)((((uint64_t)(uintptr_t)p >> 3) * 0x9E3779B97F4A7C15ull) >> 47) & (MEM_HASH_SLOTS - 1); }
static void mem_hash_insert(mem_entry *m)
{
    size_t i = mem_hash_of(m->ptr);
    while (mem_hash[i]) i = (i + 1) & (MEM_HASH_SLOTS - 1);
    mem_hash[i] = m;
}
static void mem_hash_remove(mem_entry *m)
{
    size_t i = mem_hash_of(m->ptr);
    while (mem_hash[i] != m) { if (!mem_hash[i]) return; i = (i + 1) & (MEM_HASH_SLOTS - 1); }
    for (size_t j = i;;) {
        j = (j + 1) & (MEM_HASH_SLOTS - 1);
        if (!mem_hash[j]) break;
        size_t k = mem_hash_of(mem_hash[j]->ptr);   /* stays when its home slot lies in (i, j] */
        if (i <= j ? (i < k && k <= j) : (i < k || k <= j)) continue;
        mem_hash[i] = mem_hash[j]; i = j;
    }
    mem_hash[i] = NULL;
}
static mem_entry *mem_hash_find(const void *p)
{
    for (size_t i = mem_hash_of(p); mem_hash[i]; i = (i + 1) & (MEM_HASH_SLOTS - 1))
        if (mem_hash[i]->ptr == p) return mem_hash[i];
    return NULL;
}
/* the block of an entry changes (NULL: none): every write of ptr goes through here */
static inline void mem_set_ptr(mem_entry *m, void *p)
{
    if (m->ptr == p) return;
    if (m->ptr) mem_hash_remove(m);
    m->ptr = p;
    if (p) mem_hash_insert(m);
}
static mem_entry *mem_entry_new(void)
{
    if (!mem_entries) {
        void *t = mmap(NULL, MEM_HANDLES * sizeof(mem_entry), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (t == MAP_FAILED) return NULL;
        mem_fresh = (mem_entry *)t;
        __atomic_store_n(&mem_entries, (mem_entry *)t, __ATOMIC_RELEASE);
    }
    mem_entry *m;
    if (mem_fresh < mem_entries + MEM_HANDLES) m = mem_fresh++;
    else if ((m = mem_free_head)) { mem_free_head = m->next_free; if (!mem_free_head) mem_free_tail = NULL; }
    else return NULL;
    m->next_free = NULL;
    m->flags = MEM_USED | MEM_MOVEABLE; m->lock = 0; m->ptr = NULL;
    return m;
}
static void mem_entry_release(mem_entry *m)
{
    mem_set_ptr(m, NULL);
    m->next_free = NULL;   /* clears MEM_USED */
    if (mem_free_tail) mem_free_tail->next_free = m; else mem_free_head = m;
    mem_free_tail = m;
}
static inline void *mem_handle_of(mem_entry *m) { return &m->ptr; }

static WINAPI void *tt_LocalAlloc(UINT f, SIZE_T n)
{
    if (!(f & LMEM_MOVEABLE_)) {
        void *p = heap_alloc(n, f & LMEM_ZEROINIT_);
        if (!p) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return p;
    }
    void *p = NULL;
    if (n && !(p = heap_alloc(n, f & LMEM_ZEROINIT_))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    mem_handles_enter();
    mem_entry *m = mem_entry_new();
    if (m) {
        if (f & LMEM_DISCARDABLE_) m->flags |= MEM_DISCARDABLE;
        if (!n) m->flags |= MEM_DISCARDED;
        mem_set_ptr(m, p);
    }
    mem_handles_leave();
    if (!m) { if (p) tt_heap_free(p); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return mem_handle_of(m);
}
static WINAPI void *tt_LocalFree(void *h)
{
    if (!h) return NULL;
    if (mem_handle_shaped(h)) {
        mem_handles_enter();
        mem_entry *m = mem_from_handle(h);
        void *p = m ? m->ptr : NULL;
        if (m) mem_entry_release(m);
        mem_handles_leave();
        if (m) { if (p) tt_heap_free(p); return NULL; }
    } else {
        size_t w;
        if (mem_fixed_valid(h) && tt_heap_free_checked(h)) return NULL;
        /* a pointer to nowhere is ERROR_NOACCESS on Windows */
        if (mem_ptr_shaped(h) && !tt_peek_word((const size_t *)h - 1, &w)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return h; }
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return h;
}
void *tt_local_alloc(size_t n, bool zero) { return heap_alloc(n, zero); }
/* the block of a handle, locked (LocalLock): a fixed block is its own pointer */
static WINAPI void *tt_LocalLock(void *h)
{
    if (!h) return NULL;
    if (mem_ptr_shaped(h)) {   /* a pointer is returned when there is memory behind it (Windows probes it) */
        size_t w;
        return tt_peek_word((const size_t *)h, &w) ? h : NULL;
    }
    void *p = NULL;
    mem_handles_enter();
    mem_entry *m = mem_from_handle(h);
    DWORD err = 0;
    if (!m) err = ERROR_INVALID_HANDLE;
    else if (!(p = m->ptr)) err = ERROR_DISCARDED_;
    else if (m->lock < 0xFF) m->lock++;   /* the count saturates at GMEM_LOCKCOUNT */
    mem_handles_leave();
    if (err) tt_set_last_error(err);
    return p;
}
/* LocalUnlock: TRUE while the block is still locked; FALSE with NO_ERROR when this was the last
 * lock, with ERROR_NOT_LOCKED when there was none (and for a fixed block) */
static WINAPI BOOL tt_LocalUnlock(void *h)
{
    if (mem_ptr_shaped(h)) { tt_set_last_error(ERROR_NOT_LOCKED_); return FALSE; }
    BOOL ret = FALSE; DWORD err;
    mem_handles_enter();
    mem_entry *m = mem_from_handle(h);
    if (!m) err = ERROR_INVALID_HANDLE;
    else if (!m->lock) err = ERROR_NOT_LOCKED_;
    else { ret = --m->lock != 0; err = 0; }
    mem_handles_leave();
    if (!ret) tt_set_last_error(err);
    return ret;
}
static WINAPI SIZE_T tt_LocalSize(void *h)
{
    if (mem_handle_shaped(h)) {
        mem_handles_enter();
        mem_entry *m = mem_from_handle(h);
        SIZE_T n = m && m->ptr ? tt_heap_size(m->ptr) : 0;
        mem_handles_leave();
        if (m) return n;
    } else if (mem_fixed_valid(h)) return tt_heap_size(h);
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return 0;
}
/* LocalReAlloc. LMEM_MODIFY only changes the flags (a moveable block can become discardable).
 * Otherwise an unlocked moveable block moves freely and keeps its handle; a locked one stays
 * where its lock holders see it unless LMEM_MOVEABLE allows the move (ERROR_NOT_ENOUGH_MEMORY when
 * it cannot grow in place). Size 0 with LMEM_MOVEABLE discards an unlocked block.
 * A fixed block without LMEM_MOVEABLE is resized in place where possible. Windows fails the call
 * when it is not; its heap can often extend a block where glibc's cannot, so here the block moves
 * instead and the new pointer is returned (a program that works on Windows uses the return value;
 * failing would break the ones Windows happens to serve in place). */
static void *mem_block_realloc(void *p, size_t n, bool zero, bool in_place)
{
    if (!in_place) return tt_heap_realloc(p, n, zero);
    heap_kind k = heap_classify(p);
    size_t old = k == HEAP_OURS || k == HEAP_PRIVATE ? heap_hdr(p)[0] : 0;
    if (!tt_heap_resize_in_place(p, n)) return NULL;
    if (zero && n > old) memset((uint8_t *)p + old, 0, n - old);
    return p;
}
static WINAPI void *tt_LocalReAlloc(void *h, SIZE_T n, UINT f)
{
    void *ret = NULL; DWORD err = 0;
    bool zero = f & LMEM_ZEROINIT_;
    if (mem_handle_shaped(h)) {
        mem_handles_enter();
        mem_entry *m = mem_from_handle(h);
        if (!m) err = ERROR_INVALID_HANDLE;
        else if (f & LMEM_MODIFY_) { if (f & LMEM_DISCARDABLE_) m->flags |= MEM_DISCARDABLE; ret = h; }
        else if (f & LMEM_DISCARDABLE_) err = ERROR_INVALID_PARAMETER;
        else if (n) {
            void *p = m->ptr ? mem_block_realloc(m->ptr, n, zero, m->lock && !(f & LMEM_MOVEABLE_)) : heap_alloc(n, zero);
            if (!p) err = ERROR_NOT_ENOUGH_MEMORY;
            else { mem_set_ptr(m, p); m->flags &= ~MEM_DISCARDED; ret = h; }
        } else if ((f & LMEM_MOVEABLE_) && !m->lock) {
            void *old = m->ptr;
            mem_set_ptr(m, NULL); m->flags |= MEM_DISCARDED; ret = h;
            if (old) tt_heap_free(old);
        } else err = ERROR_INVALID_PARAMETER;
        mem_handles_leave();
    } else if (!mem_fixed_valid(h)) err = ERROR_INVALID_HANDLE;
    else if (f & LMEM_MODIFY_) ret = h;
    else if (f & LMEM_DISCARDABLE_) err = ERROR_INVALID_PARAMETER;
    else if (!(ret = mem_block_realloc(h, n, zero, true)) && !(ret = mem_block_realloc(h, n, zero, false))) err = ERROR_NOT_ENOUGH_MEMORY;
    if (!ret) tt_set_last_error(err);
    return ret;
}
/* LocalFlags / GlobalFlags: the lock count and the discard state of a moveable handle, 0 for a
 * fixed block */
static UINT mem_flags(void *h)
{
    if (!mem_handle_shaped(h)) {
        if (mem_fixed_valid(h)) return 0;
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return GMEM_INVALID_HANDLE_;
    }
    UINT r = GMEM_INVALID_HANDLE_;
    mem_handles_enter();
    if (mem_entry *m = mem_from_handle(h)) {
        r = m->lock;
        if (m->flags & MEM_DISCARDABLE) r |= GMEM_DISCARDABLE_;
        if (m->flags & MEM_DISCARDED) r |= GMEM_DISCARDED_;
        if (m->flags & MEM_DDESHARE) r |= GMEM_DDESHARE_;
    }
    mem_handles_leave();
    if (r == GMEM_INVALID_HANDLE_) tt_set_last_error(ERROR_INVALID_HANDLE);
    return r;
}
static WINAPI UINT tt_GlobalFlags(void *h) { return mem_flags(h); }
static WINAPI UINT tt_LocalFlags(void *h) { UINT r = mem_flags(h); return r != GMEM_INVALID_HANDLE_ && (r & GMEM_DISCARDABLE_) ? r | LMEM_DISCARDABLE_ : r; }
/* LocalHandle / GlobalHandle: the handle of a block: the moveable handle whose block starts at p
 * (looked up in the block hash), else p itself when it is a fixed block */
static WINAPI void *tt_LocalHandle(const void *p)
{
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    void *h = NULL;
    if (mem_ptr_shaped(p)) {
        mem_handles_enter();
        if (mem_entry *m = mem_hash_find(p)) h = mem_handle_of(m);
        mem_handles_leave();
        if (!h && mem_fixed_valid(p)) h = (void *)p;
    }
    if (!h) tt_set_last_error(ERROR_INVALID_HANDLE);
    return h;
}
static WINAPI void *tt_GlobalHandle(const void *p) { return tt_LocalHandle(p); }
/* GlobalAlloc: a fixed block is never empty (LocalAlloc's may be); GMEM_DDESHARE is remembered */
static WINAPI void *tt_GlobalAlloc(UINT f, SIZE_T n)
{
    if (!(f & LMEM_MOVEABLE_) && !n) n = 1;
    void *h = tt_LocalAlloc(f, n);
    if (h && (f & GMEM_DDESHARE_) && mem_handle_shaped(h)) {
        mem_handles_enter();
        if (mem_entry *m = mem_from_handle(h)) m->flags |= MEM_DDESHARE;
        mem_handles_leave();
    }
    return h;
}
static WINAPI void *tt_GlobalFree(void *h) { return tt_LocalFree(h); }
/* GlobalReAlloc: LocalReAlloc, except that a locked block cannot be discarded or made
 * discardable (NULL, no error set), and GMEM_MODIFY | GMEM_MOVEABLE turns a fixed block into a
 * moveable one (a new handle for the same memory) */
static WINAPI void *tt_GlobalReAlloc(void *h, SIZE_T n, UINT f)
{
    if (!(f & LMEM_MODIFY_) && mem_handle_shaped(h)) {
        mem_handles_enter();
        mem_entry *m = mem_from_handle(h);
        bool refuse = m && m->lock && (!n || (f & GMEM_DISCARDABLE_));
        mem_handles_leave();
        if (refuse) return NULL;
    }
    if (!(h = tt_LocalReAlloc(h, n, f))) return NULL;
    if ((f & (LMEM_MOVEABLE_ | LMEM_MODIFY_)) == (LMEM_MOVEABLE_ | LMEM_MODIFY_) && !mem_handle_shaped(h)) {
        mem_handles_enter();
        mem_entry *m = mem_entry_new();
        if (m) { if (f & LMEM_DISCARDABLE_) m->flags |= MEM_DISCARDABLE; mem_set_ptr(m, h); }
        mem_handles_leave();
        if (!m) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        h = mem_handle_of(m);
    }
    return h;
}
static WINAPI SIZE_T tt_GlobalSize(void *h) { return tt_LocalSize(h); }
/* GlobalLock of a pointer to nowhere sets ERROR_INVALID_HANDLE (LocalLock leaves the last error alone) */
static WINAPI void *tt_GlobalLock(void *h) { void *p = tt_LocalLock(h); if (!p && h && mem_ptr_shaped(h)) tt_set_last_error(ERROR_INVALID_HANDLE); return p; }
/* GlobalUnlock of a fixed block succeeds (LocalUnlock's fails with ERROR_NOT_LOCKED) */
static WINAPI BOOL tt_GlobalUnlock(void *h) { return mem_ptr_shaped(h) ? TRUE : tt_LocalUnlock(h); }
static WINAPI void *tt_GlobalWire(void *h) { return tt_GlobalLock(h); }
static WINAPI BOOL tt_GlobalUnWire(void *h) { return tt_GlobalUnlock(h); }
static WINAPI void tt_GlobalFix(void *h) { tt_GlobalLock(h); }
static WINAPI void tt_GlobalUnfix(void *h) { tt_GlobalUnlock(h); }
/* nothing to compact or shrink in Win32 */
static WINAPI SIZE_T tt_GlobalCompact(DWORD minfree) { (void)minfree; return 0; }
static WINAPI SIZE_T tt_LocalCompact(UINT minfree) { (void)minfree; return 0; }
static WINAPI SIZE_T tt_LocalShrink(void *h, UINT n) { (void)h; (void)n; return 0; }
/* the same for Titania's own code (ole32's HGLOBAL streams): global memory by handle */
void *tt_global_alloc(unsigned flags, size_t n) { return tt_GlobalAlloc(flags, n); }
void *tt_global_realloc(void *h, size_t n, unsigned flags) { return tt_GlobalReAlloc(h, n, flags); }
void *tt_global_lock(void *h) { return tt_GlobalLock(h); }
void tt_global_unlock(void *h) { tt_GlobalUnlock(h); }
void tt_global_free(void *h) { tt_GlobalFree(h); }
/* its size; false when h is not a handle (freed, invented) */
bool tt_global_size(void *h, size_t *n)
{
    *n = 0;
    if (mem_handle_shaped(h)) {
        mem_handles_enter();
        mem_entry *m = mem_from_handle(h);
        if (m && m->ptr) *n = tt_heap_size(m->ptr);
        mem_handles_leave();
        return m != NULL;
    }
    if (!mem_fixed_valid(h)) return false;
    *n = tt_heap_size(h);
    return true;
}

typedef struct { DWORD dwLength, dwMemoryLoad; ULONGLONG ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual; } MEMORYSTATUSEX;
static WINAPI BOOL tt_GlobalMemoryStatusEx(MEMORYSTATUSEX *m);
/* GlobalMemoryStatus: SIZE_T fields; 32-bit programs see values above 4 GiB clamped, as on Windows */
typedef struct { DWORD dwLength, dwMemoryLoad; SIZE_T dwTotalPhys, dwAvailPhys, dwTotalPageFile, dwAvailPageFile, dwTotalVirtual, dwAvailVirtual; } MEMORYSTATUS_;
static WINAPI void tt_GlobalMemoryStatus(MEMORYSTATUS_ *m)
{
    if (!m) return;
    MEMORYSTATUSEX x = {}; x.dwLength = sizeof x;
    tt_GlobalMemoryStatusEx(&x);
    auto clamp = [](ULONGLONG v) { return (SIZE_T)(TT_64 || v <= 0xFFFFFFFFull ? v : 0xFFFFFFFFull); };
    m->dwLength = sizeof *m; m->dwMemoryLoad = x.dwMemoryLoad;
    m->dwTotalPhys = clamp(x.ullTotalPhys); m->dwAvailPhys = clamp(x.ullAvailPhys);
    m->dwTotalPageFile = clamp(x.ullTotalPageFile); m->dwAvailPageFile = clamp(x.ullAvailPageFile);
    m->dwTotalVirtual = clamp(x.ullTotalVirtual); m->dwAvailVirtual = clamp(x.ullAvailVirtual);
#ifndef __x86_64__
    /* a 32-bit program that is not large-address-aware never sees more than 2 GiB of physical or free
     * virtual memory here (its size math is signed); the page file values are not limited.
     * Bug: dwAvailVirtual was half of dwTotalVirtual whatever was mapped. */
    if (tt_max_app_address() < 0x80000000u) {
        if (m->dwTotalPhys > 0x7FFFFFFFu) m->dwTotalPhys = 0x7FFFFFFFu;
        if (m->dwAvailPhys > 0x7FFFFFFFu) m->dwAvailPhys = 0x7FFFFFFFu;
        if (m->dwAvailVirtual > 0x7FFFFFFFu) m->dwAvailVirtual = 0x7FFFFFFFu;
    }
#endif
}
/* the bytes mapped in [lo, hi) (Linux mappings of any kind: they are what an allocation cannot use).
 * 64-bit: the process' virtual size (one short read; everything lies inside the range). 32-bit: counted
 * from the map, since a 2 GiB program does not get the mappings above its limit; programs poll this, so
 * the count is kept for 50 ms. */
/* What is mapped in user space [lo, hi): the kernel's count of the whole address space (/proc/self/statm, one
 * short read) less what lies above hi. For a 32-bit process below 2 GiB that part is fixed once
 * tt_address_space_init has reserved it, so it is read from /proc/self/maps once. Bug: i386 read all of
 * /proc/self/maps on every call (cached 50 ms): a game polling GlobalMemoryStatus each frame stalled 0.3-2 ms
 * every third frame. */
static ULONGLONG mapped_bytes(uintptr_t lo, uintptr_t hi)
{
    (void)lo;
    unsigned long pages = 0;
    char buf[64];
    int fd = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { ssize_t n = read(fd, buf, sizeof buf - 1); close(fd); if (n > 0) { buf[n] = 0; pages = strtoul(buf, NULL, 10); } }
    ULONGLONG total = (ULONGLONG)pages * 4096;
    {   /* the pools' reservation is address space the program can still have */
        uint64_t reserved = __atomic_load_n(&vm_free_bytes, __ATOMIC_RELAXED);
        total = total > reserved ? total - reserved : 0;
    }
#ifndef __x86_64__
    static uint64_t above_plus1;   /* atomic; bytes mapped at hi and above, +1 */
    uint64_t above = __atomic_load_n(&above_plus1, __ATOMIC_RELAXED);
    if (!above) {
        uint64_t sum = 0;
        if (FILE *f = fopen("/proc/self/maps", "r")) {
            char line[512];
            while (fgets(line, sizeof line, f)) {
                unsigned long a, b;
                if (sscanf(line, "%lx-%lx", &a, &b) != 2 || b <= hi) continue;
                sum += b - (a > hi ? a : hi);
            }
            fclose(f);
        }
        above = sum + 1;
        __atomic_store_n(&above_plus1, above, __ATOMIC_RELAXED);
    }
    total = total > above - 1 ? total - (above - 1) : 0;
#else
    (void)hi;
#endif
    return total;
}
/* Bug: dwLength was not checked; a 32-bit process was told the 64-bit address space (128 TiB total, a
 * constant "available" value): programs that size caches or decide on streaming budgets from ullAvailVirtual
 * got nonsense. ullTotalVirtual is the user address space of this process (2 GiB, 4 GiB large-address-aware,
 * 128 TiB), ullAvailVirtual what is not mapped in it. */
static WINAPI BOOL tt_GlobalMemoryStatusEx(MEMORYSTATUSEX *m)
{
    if (!m || m->dwLength != sizeof *m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct sysinfo si; sysinfo(&si);
    ULONGLONG tot = (ULONGLONG)si.totalram * si.mem_unit, avail = (ULONGLONG)(si.freeram + si.bufferram) * si.mem_unit;
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) { char l[128]; unsigned long kb; while (fgets(l, sizeof l, f)) if (sscanf(l, "MemAvailable: %lu kB", &kb) == 1) { avail = (ULONGLONG)kb * 1024; break; } fclose(f); }
    m->dwMemoryLoad = tot ? (DWORD)(100 - avail * 100 / tot) : 0;
    m->ullTotalPhys = tot; m->ullAvailPhys = avail;
    m->ullTotalPageFile = tot + (ULONGLONG)si.totalswap * si.mem_unit; m->ullAvailPageFile = avail + (ULONGLONG)si.freeswap * si.mem_unit;
    uintptr_t lo = 0x10000, hi = tt_max_app_address() + 1;
    m->ullTotalVirtual = hi - lo;
    ULONGLONG used = mapped_bytes(lo, hi);
    m->ullAvailVirtual = used < m->ullTotalVirtual ? m->ullTotalVirtual - used : 0;
    m->ullAvailExtendedVirtual = 0;
    return TRUE;
}

/* ------------------------------------------------------------------ time */

#define TICKS_1601_TO_1970 116444736000000000ULL
typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef struct { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } SYSTEMTIME;

static uint64_t now_filetime(void)
{
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100 + TICKS_1601_TO_1970;
}
/* QueryPerformanceCounter: CLOCK_BOOTTIME through the vDSO in 100 ns ticks (10 MHz, QueryPerformanceFrequency).
 * Like Windows' it keeps counting while the machine sleeps or hibernates, so it stays in step with GetTickCount
 * and the interrupt time across a suspend (bug: it read CLOCK_MONOTONIC, which stops; after a resume QPC and
 * GetTickCount deltas disagreed by the time suspended. Wine reads CLOCK_MONOTONIC(_RAW)). Only the unbiased
 * interrupt time leaves the suspended time out. */
static WINAPI BOOL tt_QueryPerformanceCounter(LONGLONG *c) { *c = (LONGLONG)tt_qpc_100ns(); return TRUE; }
static WINAPI BOOL tt_QueryPerformanceFrequency(LONGLONG *f) { *f = 10000000; return TRUE; }
/* GetTickCount, GetTickCount64 and timeGetTime read the interrupt-time clock through the vDSO (tt_tick_ms:
 * CLOCK_BOOTTIME, precise, not a _COARSE clock, which steps at the kernel's HZ). Like Windows' they count the
 * time the machine spent in sleep or hibernation (bug: they read CLOCK_MONOTONIC, which stops while the host
 * is suspended; Wine has the same bug). Windows reads KUSER_SHARED_DATA here; our page (kuser.cpp) is filled
 * from the same clock by a thread, and a busy game can delay a thread: a frame loop that moves its camera by
 * GetTickCount deltas must not stutter because the updater was late. The page serves code that reads
 * 0x7FFE0000 itself; it trails these functions by at most its period (1 ms) plus the updater's wake-up
 * latency. All three are the same millisecond counter, so GetTickCount() == (DWORD)GetTickCount64() ==
 * timeGetTime() at one instant. QPC is the same clock (include/titania.h); the unbiased interrupt time trails
 * both by the suspended time, which is the page's InterruptTimeBias. */
static WINAPI __attribute__((noinline, cold)) uint64_t ms_tick_100ns(void) { return tt_tick_100ns(); }
static WINAPI __attribute__((noinline, cold)) uint64_t ms_unbiased_100ns(void) { return tt_unbiased_100ns(); }
static WINAPI DWORD tt_GetTickCount(void) { return (DWORD)tt_tick_ms(); }
static WINAPI ULONGLONG tt_GetTickCount64(void) { return tt_tick_ms(); }
static WINAPI DWORD tt_timeGetTime(void) { return (DWORD)tt_tick_ms(); }
static WINAPI void tt_GetSystemTimeAsFileTime(FILETIME *ft) { uint64_t t = now_filetime(); ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32); }
static WINAPI void tt_GetSystemTimePreciseAsFileTime(FILETIME *ft) { tt_GetSystemTimeAsFileTime(ft); }
/* the interrupt time at the clock tick, as on Windows (the *Precise variants read the clock): with the
 * suspended time; the unbiased one without it (InterruptTime - InterruptTimeBias), on CLOCK_MONOTONIC */
static WINAPI void tt_QueryInterruptTime(ULONGLONG *t) { *t = tt_kuser_mapped ? tt_kuser_interrupt_time() : ms_tick_100ns(); }
static WINAPI BOOL tt_QueryUnbiasedInterruptTime(ULONGLONG *t)
{
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *t = tt_kuser_mapped ? tt_kuser_unbiased_time() : ms_unbiased_100ns();
    return TRUE;
}
static WINAPI NTSTATUS tt_NtQuerySystemTime(LONGLONG *t) { *t = (LONGLONG)now_filetime(); return 0; }
/* the frequency is optional; a NULL counter is STATUS_ACCESS_VIOLATION (Windows probes it; bug: it crashed) */
static WINAPI NTSTATUS tt_NtQueryPerformanceCounter(LONGLONG *c, LONGLONG *f)
{
    if (!c) return (NTSTATUS)0xC0000005;
    *c = (LONGLONG)tt_qpc_100ns(); if (f) *f = 10000000;
    return 0;
}

static void tm_to_st(const struct tm *tm, int ms, SYSTEMTIME *st)
{
    st->wYear = (WORD)(tm->tm_year + 1900); st->wMonth = (WORD)(tm->tm_mon + 1); st->wDayOfWeek = (WORD)tm->tm_wday;
    st->wDay = (WORD)tm->tm_mday; st->wHour = (WORD)tm->tm_hour; st->wMinute = (WORD)tm->tm_min; st->wSecond = (WORD)tm->tm_sec; st->wMilliseconds = (WORD)ms;
}
static WINAPI void tt_GetSystemTime(SYSTEMTIME *st) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); struct tm tm; gmtime_r(&ts.tv_sec, &tm); tm_to_st(&tm, (int)(ts.tv_nsec / 1000000), st); }
static WINAPI void tt_GetLocalTime(SYSTEMTIME *st) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); struct tm tm; localtime_r(&ts.tv_sec, &tm); tm_to_st(&tm, (int)(ts.tv_nsec / 1000000), st); }
static WINAPI BOOL tt_FileTimeToSystemTime(const FILETIME *ft, SYSTEMTIME *st)
{
    uint64_t t = ((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime;
    /* signed: times before 1970 (bug: an unsigned division made them garbage) */
    int64_t rel = (int64_t)t - (int64_t)TICKS_1601_TO_1970;
    time_t s = (time_t)(rel >= 0 ? rel / 10000000 : -((-rel + 9999999) / 10000000));
    struct tm tm; gmtime_r(&s, &tm); tm_to_st(&tm, (int)((t / 10000) % 1000), st);
    return TRUE;
}
static WINAPI BOOL tt_SystemTimeToFileTime(const SYSTEMTIME *st, FILETIME *ft)
{
    struct tm tm = {}; tm.tm_year = st->wYear - 1900; tm.tm_mon = st->wMonth - 1; tm.tm_mday = st->wDay; tm.tm_hour = st->wHour; tm.tm_min = st->wMinute; tm.tm_sec = st->wSecond;
    uint64_t t = (uint64_t)timegm(&tm) * 10000000ull + TICKS_1601_TO_1970 + st->wMilliseconds * 10000ull;
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI BOOL tt_FileTimeToLocalFileTime(const FILETIME *in, FILETIME *out)
{
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    uint64_t t = (((uint64_t)in->dwHighDateTime << 32) | in->dwLowDateTime) + (int64_t)tm.tm_gmtoff * 10000000;
    out->dwLowDateTime = (DWORD)t; out->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI LONG tt_CompareFileTime(const FILETIME *a, const FILETIME *b)
{
    uint64_t x = ((uint64_t)a->dwHighDateTime << 32) | a->dwLowDateTime, y = ((uint64_t)b->dwHighDateTime << 32) | b->dwLowDateTime;
    return x < y ? -1 : x > y;
}
typedef struct { LONG Bias; WCHAR StandardName[32]; SYSTEMTIME StandardDate; LONG StandardBias; WCHAR DaylightName[32]; SYSTEMTIME DaylightDate; LONG DaylightBias; } TIME_ZONE_INFORMATION;
typedef struct { TIME_ZONE_INFORMATION tz; WCHAR TimeZoneKeyName[128]; BOOLEAN DynamicDaylightTimeDisabled; } DYNAMIC_TIME_ZONE_INFORMATION;
/* The host's zone (libc's tz database) as Windows describes it: Bias is the standard offset (UTC =
 * local + bias, minutes), StandardDate/DaylightDate the year's transitions as "n-th weekday of the
 * month" rules (wYear 0, wDay 1-5 with 5 = last) in the local time in effect before each one, and
 * the names are the Windows zone's ("W. Europe Standard Time", from ICU's IANA-to-Windows map). */
int tt_nls_tz_key(WCHAR *buf, int n);
static bool wcs_eq(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static long gmtoff_at(time_t t) { struct tm tm; localtime_r(&t, &tm); return tm.tm_gmtoff; }
/* the first second in (a, b] whose offset differs from a's */
static time_t offset_change(time_t a, time_t b)
{
    long o = gmtoff_at(a);
    while (b - a > 1) { time_t m = a + (b - a) / 2; if (gmtoff_at(m) == o) a = m; else b = m; }
    return b;
}
static void rule_date(time_t utc, long off_before, SYSTEMTIME *st)
{
    time_t l = utc + off_before; struct tm tm; gmtime_r(&l, &tm);
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int y = tm.tm_year + 1900, dim = mdays[tm.tm_mon] + (tm.tm_mon == 1 && ((y % 4 == 0 && y % 100) || y % 400 == 0));
    memset(st, 0, sizeof *st);
    st->wMonth = (WORD)(tm.tm_mon + 1); st->wDayOfWeek = (WORD)tm.tm_wday;
    st->wDay = (WORD)(tm.tm_mday + 7 > dim ? 5 : (tm.tm_mday - 1) / 7 + 1);
    st->wHour = (WORD)tm.tm_hour; st->wMinute = (WORD)tm.tm_min; st->wSecond = (WORD)tm.tm_sec;
}
static void copy_name(WCHAR *dst, const WCHAR *src) { size_t n = tt_wcslen(src); if (n > 31) n = 31; memcpy(dst, src, n * 2); dst[n] = 0; }
/* fills tz for a year; returns TIME_ZONE_ID_STANDARD (1) / DAYLIGHT (2) for now, TIME_ZONE_ID_UNKNOWN (0) without DST */
static DWORD zone_for_year_uncached(int year, TIME_ZONE_INFORMATION *tz, WCHAR *key)
{
    tzset();
    memset(tz, 0, sizeof *tz);
    struct tm jan = {}; jan.tm_year = year - 1900; jan.tm_mday = 1;
    time_t start = timegm(&jan) - 86400, end;
    struct tm dec = jan; dec.tm_year++; end = timegm(&dec) + 86400;
    long std_off = gmtoff_at(start), dst_off = std_off;
    time_t on = 0, off = 0;
    for (time_t t = start; t < end; ) {       /* day steps; DST periods are never shorter than a day */
        time_t n = t + 86400 < end ? t + 86400 : end;
        if (gmtoff_at(n) != gmtoff_at(t)) {
            time_t c = offset_change(t, n);
            long before = gmtoff_at(c - 1), after = gmtoff_at(c);
            if (after > before) { if (!on) { on = c; dst_off = after; std_off = before; } }
            else if (!off) { off = c; std_off = after; dst_off = before; }
        }
        t = n;
    }
    tz->Bias = (LONG)(-std_off / 60);
    WCHAR k[128] = {};
    if (!tt_nls_tz_key(k, 128)) { WCHAR *n = tt_u2w(tzname[0], -1); copy_name(k, n); free(n); }
    if (key) memcpy(key, k, sizeof k);
    copy_name(tz->StandardName, k);
    WCHAR d[128]; memcpy(d, k, sizeof d);
    size_t kl = tt_wcslen(d);
    static const WCHAR std_w[] = { ' ', 'S', 't', 'a', 'n', 'd', 'a', 'r', 'd', ' ', 'T', 'i', 'm', 'e' };
    if (kl >= 14 && !memcmp(d + kl - 14, std_w, sizeof std_w)) {        /* "X Standard Time" -> "X Daylight Time" */
        static const WCHAR day_w[] = { 'D', 'a', 'y', 'l', 'i', 'g', 'h', 't' };
        memcpy(d + kl - 13, day_w, sizeof day_w);
    }
    copy_name(tz->DaylightName, d);
    if (!on || !off) return 0;                                         /* no DST this year */
    tz->DaylightBias = (LONG)(-(dst_off - std_off) / 60);
    rule_date(on, std_off, &tz->DaylightDate);
    rule_date(off, dst_off, &tz->StandardDate);
    time_t now = time(NULL);
    return gmtoff_at(now) == dst_off && dst_off != std_off ? 2 : 1;
}
/* the year's rules take a scan of the year (~370 localtime calls + ICU): programs that ask per log line
 * get the answer of the last minute for the same year and TZ; whether DST is on now is worked out each time */
struct zone_cache { int year; time_t at; DWORD id; TIME_ZONE_INFORMATION tz; WCHAR key[128]; char tzenv[128]; };
static zone_cache zcache[2];
static pthread_mutex_t zcache_lock = PTHREAD_MUTEX_INITIALIZER;
static DWORD zone_for_year(int year, TIME_ZONE_INFORMATION *tz, WCHAR *key)
{
    time_t now = time(NULL);
    const char *e = getenv("TZ"); char env[128]; snprintf(env, sizeof env, "%s", e ? e : "");
    pthread_mutex_lock(&zcache_lock);
    for (zone_cache &c : zcache)
        if (c.at && c.year == year && now - c.at < 60 && now >= c.at && !strcmp(c.tzenv, env)) {
            *tz = c.tz; if (key) memcpy(key, c.key, sizeof c.key);
            DWORD id = c.id;
            pthread_mutex_unlock(&zcache_lock);
            if (id) id = gmtoff_at(now) == -(long)(tz->Bias + tz->DaylightBias) * 60 && tz->DaylightBias ? 2 : 1;
            return id;
        }
    pthread_mutex_unlock(&zcache_lock);
    zone_cache c = {}; c.year = year; c.at = now; snprintf(c.tzenv, sizeof c.tzenv, "%s", env);
    c.id = zone_for_year_uncached(year, &c.tz, c.key);
    *tz = c.tz; if (key) memcpy(key, c.key, sizeof c.key);
    pthread_mutex_lock(&zcache_lock);
    zcache[1] = zcache[0]; zcache[0] = c;
    pthread_mutex_unlock(&zcache_lock);
    return c.id;
}
static WINAPI DWORD tt_GetTimeZoneInformation(TIME_ZONE_INFORMATION *tz)
{
    if (!tz) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    return zone_for_year(tm.tm_year + 1900, tz, nullptr);
}
static WINAPI DWORD tt_GetDynamicTimeZoneInformation(DYNAMIC_TIME_ZONE_INFORMATION *dtz)
{
    if (!dtz) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    memset(dtz, 0, sizeof *dtz);
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    return zone_for_year(tm.tm_year + 1900, &dtz->tz, dtz->TimeZoneKeyName);
}
/* the rules for one year: the host zone's (dtz NULL, or its key name); another zone given by value
 * keeps its own static rules */
static WINAPI BOOL tt_GetTimeZoneInformationForYear(USHORT year, DYNAMIC_TIME_ZONE_INFORMATION *dtz, TIME_ZONE_INFORMATION *out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR key[128] = {};
    TIME_ZONE_INFORMATION tz;
    zone_for_year(year, &tz, key);
    if (dtz && dtz->TimeZoneKeyName[0] && !wcs_eq(dtz->TimeZoneKeyName, key)) {
        if (dtz->DynamicDaylightTimeDisabled || !dtz->tz.StandardName[0]) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        *out = dtz->tz;
        return TRUE;
    }
    *out = tz;
    return TRUE;
}
static WINAPI DWORD tt_GetDynamicTimeZoneInformationEffectiveYears(const DYNAMIC_TIME_ZONE_INFORMATION *dtz, DWORD *first, DWORD *last)
{
    if (!dtz || !first || !last) return ERROR_INVALID_PARAMETER;
    WCHAR key[128] = {}; TIME_ZONE_INFORMATION tz;
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    zone_for_year(tm.tm_year + 1900, &tz, key);
    if (!wcs_eq(dtz->TimeZoneKeyName, key)) return ERROR_FILE_NOT_FOUND;
    *first = 1970; *last = 2037;                      /* the span the host's tz database describes per year */
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ system information */

typedef struct {
    WORD wProcessorArchitecture, wReserved; DWORD dwPageSize; void *lpMinimumApplicationAddress, *lpMaximumApplicationAddress;
    DWORD_PTR dwActiveProcessorMask; DWORD dwNumberOfProcessors, dwProcessorType, dwAllocationGranularity; WORD wProcessorLevel, wProcessorRevision;
} SYSTEM_INFO;
/* the logical processors Windows reports: the topology fixed at process start (tt_affinity_snapshot), never
 * the calling thread's current affinity (SetThreadAffinityMask and CPU sets narrow that) */
static int topo_count(void);
int tt_ncpus(void) { return topo_count(); }
/* Highest user address: x64 0x7FFFFFFEFFFF; x86 as under WOW64: 0xFFFEFFFF for large-address-aware
 * executables (and PROTON_FORCE_LARGE_ADDRESS_AWARE), else 0x7FFEFFFF.
 *
 * Bug: a 32-bit program that is not large-address-aware was told 0x7FFEFFFF and then handed memory above it
 * (VirtualAlloc 0xE2E00000, the heap 0xF2E1AE98, thread stacks, TEBs, DLLs, views): Linux places mappings from
 * the top of the 4 GiB a 32-bit process has on a 64-bit kernel. Programs that treat such pointers as signed, or
 * use the top bit as a tag, broke. Windows gives such a process nothing above 2 GiB, whoever allocates.
 * tt_address_space_init (first thing in main, before anything is mapped for the program) therefore takes the
 * upper half away: every free range from 0x7FFF0000 up is reserved PROT_NONE, so the kernel places every later
 * mapping below it: VirtualAlloc, glibc's malloc under the heap and the CRT, thread stacks and TEBs, images,
 * file views, and what host libraries (Vulkan drivers: mapped buffers the program sees) map. What ld.so loaded
 * before stays where it is. Large-address-aware programs keep all 4 GiB. */
bool tt_kuser_reserved;   /* 0x7FFE0000 is ours to map over (kuser.cpp) */
#ifdef __x86_64__
uintptr_t tt_max_app_address(void) { return (uintptr_t)0x7FFFFFFEFFFFull; }
static bool beyond_user_space(const void *a) { return (uintptr_t)a > tt_max_app_address(); }   /* the host has nothing of the program's up there */
/* the initial thread's stack grows on demand, and only into free address space: let it grow now */
__attribute__((noinline)) static void grow_initial_stack(size_t n)
{
    volatile char *p = (volatile char *)alloca(n);
    for (size_t o = n; o >= 4096; o -= 4096) p[o - 1] = 0;
    uintptr_t a = ((uintptr_t)p + 0xFFF) & ~(uintptr_t)0xFFF, e = ((uintptr_t)p + n) & ~(uintptr_t)0xFFF;
    if (e > a) madvise((void *)a, e - a, MADV_DONTNEED);   /* the address space stays the stack's, the memory goes back */
}
/* The heap glibc made before the pools existed lies after the executable (0x55.., above 8 TB) and can no
 * longer grow (the reservation follows it), but its free memory would still be handed out: use it up. What
 * the runtime frees into it later is caught where the heap hands out blocks (heap_low_retry). */
static void drain_high_heap(void)
{
    int n = 0;
    for (size_t sz = 0x10000; sz >= 16 && n < 200000; sz /= 2)
        for (;; n++) { void *q = malloc(sz); __asm__ volatile("" : "+r"(q)); if (!q) break; if ((uintptr_t)q < VM_HOST_HI) { free(q); break; } }
    for (size_t sz = 24; sz <= 1032 && n < 200000; sz += 16)   /* the thread cache's size classes */
        for (;; n++) { void *q = malloc(sz); __asm__ volatile("" : "+r"(q)); if (!q) break; if ((uintptr_t)q < VM_HOST_HI) { free(q); break; } }
}
void tt_address_space_init(const char *exe, char **argv)
{
    (void)argv;
    const char *mode = getenv("TITANIA_VM_LAYOUT");
    if (mode && !strcmp(mode, "legacy")) return;
    struct rlimit rl;
    if (!getrlimit(RLIMIT_AS, &rl) && rl.rlim_cur != RLIM_INFINITY) return;   /* reservations count against the limit */
    uintptr_t min_addr = 0x10000;
    int fd = open("/proc/sys/vm/mmap_min_addr", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char b[32]; ssize_t r = read(fd, b, sizeof b - 1); close(fd);
        if (r > 0) { b[r] = 0; uintptr_t v = up64k(strtoul(b, NULL, 10)); if (v > min_addr) min_addr = v; }
    }
    {   /* 2 MiB, or what a small stack limit leaves (growing past RLIMIT_STACK is a fault) */
        struct rlimit sl;
        size_t room = 2u << 20;
        if (!getrlimit(RLIMIT_STACK, &sl) && sl.rlim_cur != RLIM_INFINITY && sl.rlim_cur / 2 < room) room = (size_t)(sl.rlim_cur / 2) & ~(size_t)0xFFF;
        if (room >= 0x10000) grow_initial_stack(room);
    }
    /* the free ranges, from the kernel's list (raw reads into static memory: nothing here may map anything,
     * and the whole list is read before the first reservation changes it) */
    fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    static char buf[1 << 20];
    size_t n = 0; ssize_t r;
    while (n < sizeof buf - 1 && (r = read(fd, buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
    close(fd);
    if (n >= sizeof buf - 1) return;
    buf[n] = 0;
    const uintptr_t kuser = 0x7FFE0000, top = tt_max_app_address() + 1;
    /* a pool is whole 64 KiB units; what is cut off at its ends is reserved too (bug while writing this: the
     * kernel put the PEB into such a sliver, above 8 TB) */
    static uintptr_t resv[4096][2]; static int nresv;   /* every reservation made, to take them back (below) */
    auto reserve = [](uintptr_t a, uintptr_t e, bool pool) {
        if (e <= a || nresv == (int)(sizeof resv / sizeof resv[0])) return false;
        if (mmap((void *)a, e - a, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) != (void *)a) return false;
        resv[nresv][0] = a; resv[nresv++][1] = e;
        uintptr_t pa = up64k(a), pe = e & ~(uintptr_t)0xFFFF;
        if (pool && pa < pe && vm_npool < (int)(sizeof vm_pool / sizeof vm_pool[0])) vm_pool[vm_npool++] = (vm_range){ pa, pe };
        return true;
    };
    /* a free range, cut at the layout's borders: pool | KUSER_SHARED_DATA | pool | host | pool | beyond user space */
    auto gap = [&](uintptr_t a, uintptr_t e) {
        const struct { uintptr_t lo, hi; int kind; } part[] = {
            { min_addr, kuser, 1 }, { kuser, kuser + 0x10000, 2 }, { kuser + 0x10000, VM_HOST_LO, 1 }, { VM_HOST_HI, top, 1 }, { top, ~(uintptr_t)0, 0 } };
        for (auto &pt : part) {
            uintptr_t lo = a > pt.lo ? a : pt.lo, hi = e < pt.hi ? e : pt.hi;
            if (lo >= hi) continue;
            bool ok = reserve(lo, hi, pt.kind == 1);
            if (pt.kind == 2 && ok && lo == kuser && hi == kuser + 0x10000) tt_kuser_reserved = true;
        }
    };
    uintptr_t cur = 0;
    for (char *l = buf, *nl; (nl = strchr(l, '\n')); l = nl + 1) {
        *nl = 0;
        char *end; uintptr_t lo = strtoul(l, &end, 16), hi = *end == '-' ? strtoul(end + 1, NULL, 16) : 0;
        if (hi <= cur) continue;
        if (lo >= (uintptr_t)0x800000000000ull) break;   /* [vsyscall] */
        /* below the initial stack: room to grow that is smaller than the kernel's stack guard gap, so that
         * nothing else is ever mapped into it */
        uintptr_t stop = strstr(l, "[stack]") && lo > cur + 0x80000 ? lo - 0x80000 : lo;
        if (lo > cur) gap(cur, stop);
        cur = hi;
    }
    gap(cur, (uintptr_t)0x7FFFFFFFF000ull);
    /* The layout stands on one assumption: the kernel puts what it places itself (malloc, thread stacks, host
     * libraries) into the window left free. Checked, not assumed. Bug: with the kernel's bottom-up layout
     * (setarch -L / ADDR_COMPAT_LAYOUT, vm.legacy_va_layout=1: the search starts at 42 TB, above the window) and
     * wherever else the window is out of the kernel's reach (valgrind, qemu-user), every mmap without an address
     * failed from here on and the process died at startup (SIGSEGV). Then: everything is given back and the
     * process runs in the legacy layout. */
    if (nresv) {
        const size_t probe_size = (size_t)64 << 20;
        void *probe = mmap(NULL, probe_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        bool ok = probe != MAP_FAILED && (uintptr_t)probe >= VM_HOST_LO && (uintptr_t)probe + probe_size <= VM_HOST_HI;
        if (probe != MAP_FAILED) munmap(probe, probe_size);
        if (!ok) {
            for (int i = 0; i < nresv; i++) munmap((void *)resv[i][0], resv[i][1] - resv[i][0]);
            nresv = 0; vm_npool = 0; tt_kuser_reserved = false;
            tt_log("vm: the kernel does not place mappings in [6 TB, 8 TB) here (%s): legacy address-space layout\n",
                   probe == MAP_FAILED ? "no room for a mapping without an address" : "a mapping without an address landed elsewhere");
            return;
        }
    }
    if (!vm_npool) return;
    vm_capfree = vm_npool + 256;
    vm_free = (vm_range *)malloc(sizeof(vm_range) * vm_capfree);
    if (!vm_free) { vm_npool = 0; return; }
    memcpy(vm_free, vm_pool, sizeof(vm_range) * vm_npool); vm_nfree = vm_npool;
    uint64_t total = 0;
    for (int i = 0; i < vm_npool; i++) total += vm_pool[i].hi - vm_pool[i].lo;
    __atomic_store_n(&vm_free_bytes, total, __ATOMIC_RELAXED);
    tt_vm_low = true;
    { const char *tm = getenv("TITANIA_VM_TEST"); vm_test_remap_fail = tm && !strcmp(tm, "remapfail"); }
    /* The one range that is not the runtime's to keep: Easy Anti-Cheat's EOS bootstrapper (start_protected_game.exe)
     * is written against Wine's process model and maps one page at 0x700100000000 with a raw Linux mmap, from which
     * it makes its Linux system calls (Wine: ntdll/unix/signal_x86_64.c, sigsys_handler). Bug: the address lay in
     * the reservation and the mmap failed. With Easy Anti-Cheat support on (TITANIA_EAC, the default) and in that
     * program only (tt_anticheat_main_launcher: 2), the 64 KiB allocation unit that starts there is taken out of the pool and
     * unmapped, now, before any host library is loaded. One unit, not one page: the allocator works in units, and
     * the kernel fills a free range from its top, so the 15 pages above the bootstrapper's take what small
     * mappings the host makes without an address before the bootstrapper gets to its own (a hole of exactly one
     * page would be the first address the kernel hands out for a one-page mapping). What is left of the risk:
     * more than 60 KiB of such small host mappings before the bootstrapper's mmap would take its page; and those
     * mappings lie above 8 TB, in this launcher process only. Every other process keeps the whole reservation. */
    {
        extern int tt_anticheat_main_launcher(void);   /* anticheat.cpp: the program's kind, 0 unless its switch is on */
        const uintptr_t eos_lo = (uintptr_t)0x700100000000ull, eos_hi = eos_lo + 0x10000;
        if (exe && tt_anticheat_main_launcher() == 2) {
            int i = vm_free_at(eos_lo);
            if (i < vm_nfree && vm_free[i].lo <= eos_lo && eos_hi <= vm_free[i].hi && vm_cut(i, eos_lo, eos_hi)) munmap((void *)eos_lo, eos_hi - eos_lo);
            else tt_log("vm: the range of the EOS bootstrapper's system-call page (%#lx) is not free\n", (unsigned long)eos_lo);
        }
    }
    drain_high_heap();
    /* Where bottom-up placement starts. Windows: low, right above 64 KiB; for an executable linked
     * /HIGHENTROPYVA (IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) a random 64 KiB boundary with 24 bits of
     * entropy, which puts data at 1 TB and above and leaves the low 4 GiB to images and to allocations that
     * ask for them (zero_bits). TITANIA_ASLR=0: always low, the same addresses in every run. */
    const char *aslr = getenv("TITANIA_ASLR");
    if (aslr && !strcmp(aslr, "0")) return;
    fd = open(exe, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    uint8_t h[0x40]; uint32_t pe = 0; uint8_t nt[24 + 72];
    if (pread(fd, h, sizeof h, 0) == (ssize_t)sizeof h && h[0] == 'M' && h[1] == 'Z' && (pe = *(uint32_t *)(h + 0x3C), true) &&
        pread(fd, nt, sizeof nt, pe) == (ssize_t)sizeof nt && !memcmp(nt, "PE\0\0", 4) && *(uint16_t *)(nt + 24) == 0x20B &&
        (*(uint16_t *)(nt + 24 + 70) & 0x20)) {
        uint32_t rnd = 0;
        if (getrandom(&rnd, sizeof rnd, 0) != (ssize_t)sizeof rnd) rnd = (uint32_t)getpid() * 2654435761u;
        vm_start = (uintptr_t)0x10000000000ull + ((uintptr_t)(rnd & 0xFFFFFF) << 16);
    }
    close(fd);
}
#else
static uintptr_t user_limit = 0x7FFEFFFFu;
static uintptr_t beyond[128][2]; static int nbeyond;   /* what tt_address_space_init reserved: no memory, to the program */
uintptr_t tt_max_app_address(void) { return user_limit; }
/* The legacy mmap layout (ulimit -s unlimited, personality ADDR_COMPAT_LAYOUT, vm.legacy_va_layout): the
 * kernel places mappings bottom-up from a third of the address space and never looks below it, so a third of
 * a 32-bit program's memory is out of reach (1212 of 1956 MiB could be had). The first two are this process's
 * own settings: give the stack a limit, clear the personality bit and start again. */
static void leave_legacy_layout(char **argv)
{
    struct rlimit rl;
    bool unlimited = !getrlimit(RLIMIT_STACK, &rl) && rl.rlim_cur == RLIM_INFINITY;
    int pers = personality(0xFFFFFFFF);
    bool compat = pers != -1 && (pers & ADDR_COMPAT_LAYOUT);
    if (getenv("TITANIA_VA_LAYOUT")) { unsetenv("TITANIA_VA_LAYOUT"); unlimited = compat = false; }   /* started again already */
    if (unlimited || compat) {
        if (unlimited) { rl.rlim_cur = 8u << 20; setrlimit(RLIMIT_STACK, &rl); }
        if (compat) personality(pers & ~ADDR_COMPAT_LAYOUT);
        setenv("TITANIA_VA_LAYOUT", "1", 1);
        execv("/proc/self/exe", argv);
        unsetenv("TITANIA_VA_LAYOUT");
    }
    char c = '0';
    int fd = open("/proc/sys/vm/legacy_va_layout", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { if (read(fd, &c, 1) != 1) c = '0'; close(fd); }
    if (c != '0') tt_log("vm.legacy_va_layout is set: about a third of this 32-bit program's address space cannot be used\n");
}
/* Host libraries a program brings in later take its address space when they are mapped after the reservation
 * below: the Vulkan loader and its drivers (Mesa with LLVM: 204 MiB of a 2 GiB program measured). Loading
 * them now, while everything still maps above 2 GiB, keeps them there. For GUI programs and those that import
 * a graphics API (TITANIA_PRELOAD_GPU=1: always, 0: never); what a program loads on its own later (OpenGL drivers, a
 * Direct3D DLL loaded by name) still lands below. */
static void preload_host_libraries(void)
{
    void *vk = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!vk) return;
    typedef int (*enum_t)(const char *, uint32_t *, void *);
    if (enum_t e = (enum_t)dlsym(vk, "vkEnumerateInstanceExtensionProperties")) { uint32_t n = 0; e(NULL, &n, NULL); }   /* loads the drivers */
}
/* the program's import table names a graphics DLL (read from the file: nothing is mapped yet) */
static bool imports_graphics(int fd)
{
    uint8_t h[0x40]; uint8_t nt[24 + 240]; 
    if (pread(fd, h, sizeof h, 0) != (ssize_t)sizeof h) return false;
    uint32_t pe = *(uint32_t *)(h + 0x3C);
    if (pread(fd, nt, sizeof nt, pe) < 24 + 0x70) return false;
    unsigned nsec = *(uint16_t *)(nt + 6), ohsz = *(uint16_t *)(nt + 20);
    bool plus = *(uint16_t *)(nt + 24) == 0x20B;
    uint32_t imp_rva = *(uint32_t *)(nt + 24 + (plus ? 112 : 96) + 8), imp_size = *(uint32_t *)(nt + 24 + (plus ? 112 : 96) + 12);
    if (!imp_rva || nsec > 96 || *(uint32_t *)(nt + 24 + (plus ? 108 : 92)) < 2) return false;   /* NumberOfRvaAndSizes */
    uint8_t sec[96 * 40];
    if (pread(fd, sec, nsec * 40, pe + 24 + ohsz) != (ssize_t)(nsec * 40)) return false;
    auto off = [&](uint32_t rva) -> off_t {
        for (unsigned i = 0; i < nsec; i++) {
            uint32_t va = *(uint32_t *)(sec + i * 40 + 12), raw = *(uint32_t *)(sec + i * 40 + 16), ptr = *(uint32_t *)(sec + i * 40 + 20);
            if (rva >= va && rva < va + raw) return (off_t)(ptr + (rva - va));
        }
        return -1;
    };
    static const char *const gfx[] = { "d3d8", "d3d9", "d3d10", "d3d11", "d3d12", "dxgi", "ddraw", "opengl32", "vulkan-1", "d3dx", "d2d1" };
    for (uint32_t i = 0; i < 512 && (i + 1) * 20 <= (imp_size ? imp_size : 512 * 20); i++) {
        uint8_t d[20]; char name[32] = "";
        off_t o = off(imp_rva + i * 20);
        if (o < 0 || pread(fd, d, 20, o) != 20 || !*(uint32_t *)(d + 12)) break;
        off_t no = off(*(uint32_t *)(d + 12));
        if (no < 0 || pread(fd, name, sizeof name - 1, no) <= 0) continue;
        for (const char *g : gfx) if (!strncasecmp(name, g, strlen(g))) return true;
    }
    return false;
}
void tt_address_space_init(const char *exe, char **argv)
{
    leave_legacy_layout(argv);
    const char *force = getenv("PROTON_FORCE_LARGE_ADDRESS_AWARE");
    bool laa = force && *force && strcmp(force, "0");
    int fd = laa ? -1 : open(exe, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        uint8_t h[0x40]; uint32_t pe = 0; uint8_t fh[24];
        if (pread(fd, h, sizeof h, 0) == (ssize_t)sizeof h && h[0] == 'M' && h[1] == 'Z' && (pe = *(uint32_t *)(h + 0x3C), true) &&
            pread(fd, fh, sizeof fh, pe) == (ssize_t)sizeof fh && !memcmp(fh, "PE\0\0", 4))
            laa = *(uint16_t *)(fh + 4 + 18) & 0x20;   /* IMAGE_FILE_LARGE_ADDRESS_AWARE */
        /* a GUI program: most engines load their renderer through a DLL of their own or by name, which the
         * program's import table does not show */
        uint16_t subsystem = 0;
        bool gui = pe && pread(fd, &subsystem, 2, (off_t)pe + 24 + 68) == 2 && subsystem == 2;   /* IMAGE_SUBSYSTEM_WINDOWS_GUI */
        const char *pre = getenv("TITANIA_PRELOAD_GPU");
        if (!laa && (pre ? !strcmp(pre, "1") : gui || imports_graphics(fd))) preload_host_libraries();
        close(fd);
    }
    if (laa) { user_limit = 0xFFFEFFFFu; return; }
    /* mappings now start right below 0x7FFF0000: keep the 64 KiB of KUSER_SHARED_DATA (0x7FFE0000: one page of
     * data, the rest reserved, as on Windows) for tt_kuser_init. Bug while writing this: the first malloc arena
     * landed there, the page was not mapped, and programs reading the tick count from it spun forever. */
    tt_kuser_reserved = mmap((void *)0x7FFE0000, 0x10000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) == (void *)0x7FFE0000;
    /* the free ranges above the limit, from the kernel's list (raw reads: nothing here may map memory up there) */
    fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    static char buf[1 << 18];   /* the whole list is read before anything is mapped: reserving changes it */
    size_t n = 0; ssize_t r;
    while (n < sizeof buf - 1 && (r = read(fd, buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
    close(fd);
    buf[n] = 0;
    uintptr_t cur = user_limit + 1;
    auto reserve = [](uintptr_t a, uintptr_t e) {
        if (e <= a || mmap((void *)a, e - a, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) != (void *)a) return false;
        if (nbeyond < (int)(sizeof beyond / sizeof beyond[0])) { beyond[nbeyond][0] = a; beyond[nbeyond][1] = e; nbeyond++; }
        return true;
    };
    for (char *l = buf, *nl; (nl = strchr(l, '\n')); l = nl + 1) {
        *nl = 0;
        char *end; uintptr_t lo = strtoul(l, &end, 16), hi = *end == '-' ? strtoul(end + 1, NULL, 16) : 0;
        if (hi <= cur) continue;
        /* the initial thread's stack grows down on demand: leave it room (less than the kernel's stack guard
         * gap, where nothing else can be mapped; an inaccessible mapping below does not stop the growth) */
        uintptr_t stop = strstr(l, "[stack]") && lo > cur + 0x80000 ? lo - 0x80000 : lo;
        if (lo > cur) reserve(cur, stop);
        cur = hi;
    }
    /* beyond the last mapping, as far as the kernel lets a 32-bit process map (0xFFFFE000 on a 64-bit kernel,
     * 0xC0000000 on a 32-bit one) */
    for (uintptr_t top : { 0xFFFFF000u, 0xFFFFE000u, 0xFFFFD000u, 0xFFFF0000u, 0xC0000000u })
        if (cur < top && reserve(cur, top)) break;
}
/* an address above the user limit that holds nothing the program can have: free, or reserved above. (Host
 * libraries ld.so mapped up there before main stay visible: programs query the functions they import.) */
static bool beyond_user_space(const void *a)
{
    if ((uintptr_t)a <= user_limit) return false;
    for (int i = 0; i < nbeyond; i++) if ((uintptr_t)a >= beyond[i][0] && (uintptr_t)a < beyond[i][1]) return true;
    return false;
}
#endif
static void system_info(SYSTEM_INFO *si, bool native)
{
    memset(si, 0, sizeof *si);
    bool x64 = TT_64 || native;   /* a 32-bit process sees an Intel x86 system, GetNativeSystemInfo the real one */
    si->wProcessorArchitecture = x64 ? 9 /* AMD64 */ : 0 /* INTEL */;
    si->dwPageSize = 4096;
    si->lpMinimumApplicationAddress = (void *)0x10000;
    si->lpMaximumApplicationAddress = (void *)tt_max_app_address();
    int n = tt_ncpus();
    int bits = 8 * (int)sizeof(ULONG_PTR);
    si->dwActiveProcessorMask = n >= bits ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << n) - 1;
    si->dwNumberOfProcessors = (DWORD)(n > bits ? bits : n);
    si->dwProcessorType = x64 ? 8664 : 586;
    si->dwAllocationGranularity = 0x10000;
    /* Level: the family with the extended family; Revision: model (with the extended model) << 8 |
     * stepping (bug: the raw base family and CPUID signature, so a Zen CPU said level 15) */
    unsigned a, b, c, d; __cpuid(1, a, b, c, d);
    unsigned family = (a >> 8) & 0xF, model = (a >> 4) & 0xF;
    if (family == 0xF) family += (a >> 20) & 0xFF;
    if (family >= 6) model |= ((a >> 16) & 0xF) << 4;
    si->wProcessorLevel = (WORD)family; si->wProcessorRevision = (WORD)(model << 8 | (a & 0xF));
}
static WINAPI void tt_GetSystemInfo(SYSTEM_INFO *si) { system_info(si, false); }
static WINAPI void tt_GetNativeSystemInfo(SYSTEM_INFO *si) { system_info(si, true); }
/* the clock advances 15.625 ms per tick and is not adjusted (time is kept by the host) */
static WINAPI BOOL tt_GetSystemTimeAdjustment(DWORD *adj, DWORD *incr, BOOL *disabled)
{
    if (adj) *adj = 156250;
    if (incr) *incr = 156250;
    if (disabled) *disabled = TRUE;
    return TRUE;
}

/* features that need OS support count only when the OS saves their registers (XCR0), as on
 * Windows: a CPU with AVX under a hypervisor that hides XSAVE reports no AVX */
BOOL tt_processor_feature(DWORD f)
{
    unsigned a, b, c, d; __cpuid(1, a, b, c, d);
    unsigned b7 = 0, c7 = 0, d7 = 0, a7 = 0; __cpuid_count(7, 0, a7, b7, c7, d7);
    bool osxsave = (c >> 27) & 1;
    uint64_t xcr0 = 0;
    if (osxsave) { unsigned lo, hi; __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0)); xcr0 = ((uint64_t)hi << 32) | lo; }
    bool ymm = (xcr0 & 6) == 6, zmm = ymm && (xcr0 & 0xE0) == 0xE0;
    switch (f) {
    case 2: return 1;                 /* PF_COMPARE_EXCHANGE_DOUBLE */
    case 3: return (d >> 23) & 1;     /* MMX */
    case 6: return (d >> 25) & 1;     /* XMMI (SSE) */
    case 7: return 0;                 /* 3DNOW */
    case 8: return 1;                 /* RDTSC */
    case 9: return 1;                 /* PAE */
    case 10: return (d >> 26) & 1;    /* SSE2 */
    case 12: return 1;                /* NX */
    case 13: return c & 1;            /* SSE3 */
    case 14: return (c >> 13) & 1;    /* CMPXCHG16B */
    case 17: return osxsave;          /* XSAVE enabled */
    case 23: return 1;                /* FASTFAIL */
    case 36: return (c >> 9) & 1;     /* SSSE3 */
    case 37: return (c >> 19) & 1;    /* SSE4_1 */
    case 38: return (c >> 20) & 1;    /* SSE4_2 */
    case 39: return ymm && ((c >> 28) & 1);      /* AVX */
    case 40: return ymm && ((b7 >> 5) & 1);      /* AVX2 */
    case 41: return zmm && ((b7 >> 16) & 1);     /* AVX512F */
    default: return 0;
    }
}
static WINAPI BOOL tt_IsProcessorFeaturePresent(DWORD f) { return tt_processor_feature(f); }

typedef struct { DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; char szCSDVersion[128]; WORD wSP[2], wSuiteMask; BYTE wProductType, wReserved; } OSVERSIONINFOEXA;
typedef struct { DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; WCHAR szCSDVersion[128]; WORD wSP[2], wSuiteMask; BYTE wProductType, wReserved; } OSVERSIONINFOEXW;
static WINAPI BOOL tt_GetVersionExA(OSVERSIONINFOEXA *v)
{
    DWORD sz = v->dwOSVersionInfoSize; memset(v, 0, sz); v->dwOSVersionInfoSize = sz;
    v->dwMajorVersion = TT_WIN_MAJOR; v->dwMinorVersion = TT_WIN_MINOR; v->dwBuildNumber = TT_WIN_BUILD; v->dwPlatformId = 2;
    if (sz >= sizeof *v) { v->wSuiteMask = 0x100 /* VER_SUITE_SINGLEUSERTS, as Windows 10 Pro */; v->wProductType = 1; }
    return TRUE;
}
static WINAPI BOOL tt_GetVersionExW(OSVERSIONINFOEXW *v)
{
    DWORD sz = v->dwOSVersionInfoSize; memset(v, 0, sz); v->dwOSVersionInfoSize = sz;
    v->dwMajorVersion = TT_WIN_MAJOR; v->dwMinorVersion = TT_WIN_MINOR; v->dwBuildNumber = TT_WIN_BUILD; v->dwPlatformId = 2;
    if (sz >= sizeof *v) { v->wSuiteMask = 0x100 /* VER_SUITE_SINGLEUSERTS, as Windows 10 Pro */; v->wProductType = 1; }
    return TRUE;
}
static WINAPI NTSTATUS tt_RtlGetVersion(OSVERSIONINFOEXW *v) { tt_GetVersionExW(v); return 0; }
static WINAPI DWORD tt_GetVersion(void) { return ((DWORD)TT_WIN_BUILD << 16) | TT_WIN_MINOR << 8 | TT_WIN_MAJOR; }
/* VerSetConditionMask: three bits of condition per VER_* type bit, in bit order */
static WINAPI ULONGLONG tt_VerSetConditionMask(ULONGLONG m, DWORD types, BYTE cond)
{
    if (!types || !(cond & 7)) return m;
    for (int i = 0; i < 8; i++) if (types >> i & 1) { m &= ~(7ull << (3 * i)); m |= (ULONGLONG)(cond & 7) << (3 * i); }
    return m;
}
/* VerifyVersionInfo against what Titania reports: Windows 10.0.19045, no service pack, workstation.
 * Major/minor/service pack form one ordered tuple compared with the condition of its most significant
 * named part, as Windows does; build, platform, product type and suite are compared on their own. */
struct OSVERSIONINFOEXW_ { DWORD size, major, minor, build, platform; WCHAR csd[128]; WORD sp_major, sp_minor, suite; BYTE product, reserved; };
static bool ver_cmp(uint64_t have, uint64_t want, int cond)
{
    switch (cond) { case 1: return have == want; case 2: return have > want; case 3: return have >= want; case 4: return have < want; case 5: return have <= want; }
    return false;
}
/* the comparison: 0 (STATUS_SUCCESS), STATUS_INVALID_PARAMETER (no structure, no types or no conditions) or
 * STATUS_REVISION_MISMATCH */
static NTSTATUS verify_version(const OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask)
{
    if (!v || !types || !mask) return (NTSTATUS)0xC000000D;
    auto cond = [&](int bit) { return (int)(mask >> (3 * bit) & 7); };
    const uint64_t have_major = TT_WIN_MAJOR, have_minor = TT_WIN_MINOR, have_build = TT_WIN_BUILD, have_platform = 2, have_product = 1 /* VER_NT_WORKSTATION */;
    bool ok = true;
    /* the tuple: bits 1 (MAJOR), 0 (MINOR), 5 (SERVICEPACKMAJOR), 4 (SERVICEPACKMINOR) */
    static const int order[4] = { 1, 0, 5, 4 };
    int tc = 0;
    uint64_t have = 0, want = 0;
    for (int k = 0; k < 4; k++) {
        int bit = order[k];
        uint64_t hv = k == 0 ? have_major : k == 1 ? have_minor : 0, wv = k == 0 ? v->major : k == 1 ? v->minor : k == 2 ? v->sp_major : v->sp_minor;
        have = have << 16 | (hv & 0xFFFF); want = want << 16 | (wv & 0xFFFF);
        if ((types >> bit & 1) && !tc) tc = cond(bit);
        if (!(types >> bit & 1)) { want = (want & ~0xFFFFull) | (have & 0xFFFF); }   /* unnamed parts compare equal */
    }
    if (types & (0x1 | 0x2 | 0x10 | 0x20)) ok &= tc ? ver_cmp(have, want, tc) : false;
    if (types & 0x4) ok &= ver_cmp(have_build, v->build, cond(2));
    if (types & 0x8) ok &= ver_cmp(have_platform, v->platform, cond(3));
    if (types & 0x80) ok &= ver_cmp(have_product, v->product, cond(7));
    if (types & 0x40) {   /* suite: VER_AND = all named bits present, VER_OR = any (none named: passes); others invalid */
        const WORD have_suite = 0x100 /* VER_SUITE_SINGLEUSERTS, what GetVersionEx reports */;
        int c = cond(6);
        if (c != 6 && c != 7) return (NTSTATUS)0xC000000D;
        ok &= c == 7 ? (!v->suite || (have_suite & v->suite) != 0) : (have_suite & v->suite) == v->suite;
    }
    return ok ? 0 : (NTSTATUS)0xC0000059;
}
static WINAPI BOOL tt_VerifyVersionInfoW(OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask)
{
    NTSTATUS st = verify_version(v, types, mask);
    if (st) { tt_set_last_error(st == (NTSTATUS)0xC0000059 ? 1150 /* ERROR_OLD_WIN_VERSION */ : 160 /* ERROR_BAD_ARGUMENTS */); return FALSE; }
    return TRUE;
}
/* RtlVerifyVersionInfo: the same comparison as an NTSTATUS (the .NET Framework's clr.dll and WPF ask it; the missing
 * export returned 0 = success for every version, so a check for a newer Windows passed) */
static WINAPI NTSTATUS tt_RtlVerifyVersionInfo(OSVERSIONINFOEXW_ *v, DWORD types, ULONGLONG mask) { return verify_version(v, types, mask); }
static WINAPI void tt_RtlGetNtVersionNumbers(DWORD *maj, DWORD *min, DWORD *build) { if (maj) *maj = TT_WIN_MAJOR; if (min) *min = TT_WIN_MINOR; if (build) *build = 0xF0000000 | TT_WIN_BUILD; }
/* RtlGetDeviceFamilyInfoEnum: the version as four 16-bit parts (10.0.19045.3803: the build and UBR of the registry's
 * CurrentVersion key), the family DEVICEFAMILYINFOENUM_DESKTOP and the device form DEVICEFAMILYDEVICEFORM_UNKNOWN (a PC
 * whose firmware names no form). NULL outputs are skipped, as on Windows. Chromium's setup and base::win::OSInfo
 * check the family and crash on a missing export. */
static WINAPI void tt_RtlGetDeviceFamilyInfoEnum(ULONGLONG *uap, DWORD *family, DWORD *form)
{
    if (uap) *uap = (ULONGLONG)TT_WIN_MAJOR << 48 | (ULONGLONG)TT_WIN_MINOR << 32 | (ULONGLONG)TT_WIN_BUILD << 16 | TT_WIN_UBR;
    if (family) *family = 3;   /* DEVICEFAMILYINFOENUM_DESKTOP */
    if (form) *form = 0;       /* DEVICEFAMILYDEVICEFORM_UNKNOWN */
}

/* The computer name: the prefix's (HKLM\System\CurrentControlSet\Control\ComputerName\ComputerName, seeded once from
 * the host name, src/fingerprint.cpp), the same in WMI, LookupAccountSid and GetUserNameEx (bug: "TITANIA" here and
 * the live host name there). A workgroup machine: the DNS domain is empty.
 * Too small a buffer: the size with the terminator, ERROR_MORE_DATA (GetComputerNameA/W: ERROR_BUFFER_OVERFLOW). */
static BOOL computer_name_ex(int type, LPWSTR b, DWORD *n)
{
    if (type < 0 || type > 7 /* ComputerNamePhysicalDnsFullyQualified */ || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* NetBIOS forms (0, 4): the computer name; DNS host name and fully qualified forms (1, 3, 5, 7): the DNS host
     * name (Tcpip\Parameters Hostname, seeded once; was the NetBIOS name); DNS domain forms (2, 6): none */
    std::string name = (type == 2 || type == 6) ? std::string() : (type == 0 || type == 4) ? tt_fp::computer_name() : tt_fp::dns_host_name();
    DWORD len = (DWORD)name.size();
    if (!b || *n < len + 1) { *n = len + 1; tt_set_last_error(234 /* ERROR_MORE_DATA */); return FALSE; }
    for (DWORD i = 0; i < len; i++) b[i] = (WCHAR)(unsigned char)name[i];
    b[len] = 0; *n = len;
    return TRUE;
}
static __attribute__((noinline)) BOOL computer_name_a(LPSTR b, DWORD *n)
{
    WCHAR w[64]; DWORD wn = 64;
    if (!computer_name_ex(0, w, &wn)) return FALSE;   /* the name is ASCII */
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!b || *n < wn + 1) { *n = wn + 1; tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */); return FALSE; }
    for (DWORD i = 0; i <= wn; i++) b[i] = (char)w[i];
    *n = wn;
    return TRUE;
}
static WINAPI BOOL tt_GetComputerNameA(LPSTR b, DWORD *n) { return computer_name_a(b, n); }
static WINAPI BOOL tt_GetComputerNameW(LPWSTR b, DWORD *n)
{
    if (computer_name_ex(0, b, n)) return TRUE;
    if (tt_get_last_error() == 234) tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */);
    return FALSE;
}
static WINAPI BOOL tt_GetComputerNameExW(int t, LPWSTR b, DWORD *n) { return computer_name_ex(t, b, n); }
static WINAPI BOOL tt_GetUserNameA(LPSTR b, DWORD *n)
{
    tt::UA u(tt_user_name());   /* the ANSI code page */
    DWORD l = (DWORD)strlen(u) + 1;
    if (*n < l) { *n = l; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(b, u.c_str(), l); *n = l; return TRUE;
}
static WINAPI BOOL tt_GetUserNameW(LPWSTR b, DWORD *n)
{
    WCHAR *w = tt_u2w(tt_user_name(), -1); DWORD l = (DWORD)tt_wcslen(w) + 1;
    if (*n < l) { *n = l; free(w); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(b, w, l * 2); *n = l; free(w); return TRUE;
}
/* ------------------------------------------------------------------ processor topology
 * From /sys/devices/system/cpu (cores, packages, caches) and /sys/devices/system/node (NUMA).
 * Online CPUs are numbered 0..n-1 in group 0 (at most one KAFFINITY's worth of bits). Thread pools
 * and schedulers (ConcRT, the Windows thread pool users, engines' job systems) build their worker
 * layout from these records, so the relation filter and the record layouts matter. */
namespace {
struct topo_cache { int level, type; DWORD size, line, ways; uint64_t mask; };
struct topo { int n = 0; std::vector<int> ids; std::vector<uint64_t> cores, packages, nodes; std::vector<bool> smt; std::vector<BYTE> eff;
              std::vector<topo_cache> caches; };   /* ids: Linux CPU of each index; eff: EfficiencyClass per core */
}
static int read_int_file(const char *path, int def)
{
    FILE *f = fopen(path, "r"); if (!f) return def;
    int v = def; if (fscanf(f, "%d", &v) != 1) v = def;
    fclose(f); return v;
}
static bool read_str_file(const char *path, char *out, size_t n)
{
    FILE *f = fopen(path, "r"); if (!f) return false;
    bool ok = fgets(out, (int)n, f) != NULL;
    fclose(f);
    if (ok) { size_t l = strlen(out); while (l && (out[l - 1] == '\n' || out[l - 1] == ' ')) out[--l] = 0; }
    return ok;
}
/* "0-3,8,10-11" -> ids */
static std::vector<int> parse_cpulist(const char *s)
{
    std::vector<int> r;
    while (*s) {
        char *e; long a = strtol(s, &e, 10); if (e == s) break;
        long z = a; s = e;
        if (*s == '-') { z = strtol(s + 1, &e, 10); s = e; }
        for (long i = a; i <= z && i - a < 4096; i++) r.push_back((int)i);
        if (*s == ',') s++; else if (*s) s++;
    }
    return r;
}
/* the process' affinity when it started (after PROTON_CPU_TOPOLOGY): what a thread without a Windows
 * affinity runs on, all of it (also CPUs past the 64 (32-bit: 32) a Windows processor group shows) */
static cpu_set_t startup_aff;
static int startup_aff_ok;
static topo *topo_cur;
static topo *topo_build(void);
void tt_affinity_snapshot(void)   /* main(), single-threaded, once the process affinity is final */
{
    if (sched_getaffinity(0, sizeof startup_aff, &startup_aff) || !CPU_COUNT(&startup_aff)) return;
    __atomic_store_n(&startup_aff_ok, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&topo_cur, topo_build(), __ATOMIC_RELEASE);   /* a topology from before (environment setup) is left alone */
}
const cpu_set_t *tt_startup_affinity(void) { return __atomic_load_n(&startup_aff_ok, __ATOMIC_ACQUIRE) ? &startup_aff : nullptr; }
static const topo &get_topo(void)
{
    if (topo *t = __atomic_load_n(&topo_cur, __ATOMIC_ACQUIRE)) return *t;
    topo *nt = topo_build(), *expected = NULL;
    if (!__atomic_compare_exchange_n(&topo_cur, &expected, nt, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { delete nt; return *expected; }
    return *nt;
}
static int topo_count(void) { return get_topo().n; }
static topo *topo_build(void)
{
    topo *nt = new topo();
    char buf[1024];
    std::vector<int> ids;
    if (read_str_file("/sys/devices/system/cpu/online", buf, sizeof buf)) ids = parse_cpulist(buf);
    if (ids.empty()) for (int i = 0; i < get_nprocs(); i++) ids.push_back(i);
    {
        cpu_set_t aff; const cpu_set_t *a = tt_startup_affinity();
        if (!a && !sched_getaffinity(0, sizeof aff, &aff)) a = &aff;
        if (a) { std::vector<int> k; for (int c : ids) if (c < CPU_SETSIZE && CPU_ISSET(c, a)) k.push_back(c); if (!k.empty()) ids.swap(k); }
    }
    if (ids.size() > 8 * sizeof(ULONG_PTR)) ids.resize(8 * sizeof(ULONG_PTR));
    nt->n = (int)ids.size();
    nt->ids = ids;
    std::vector<long> cap;   /* cpu_capacity (hybrid CPUs: bigger is faster), -1 if unknown */
    auto bit = [](int i) { return (uint64_t)1 << i; };
    auto index_of = [&](int cpu) { for (size_t i = 0; i < ids.size(); i++) if (ids[i] == cpu) return (int)i; return -1; };
    auto mask_of_list = [&](const char *list) { uint64_t m = 0; for (int c : parse_cpulist(list)) { int i = index_of(c); if (i >= 0) m |= bit(i); } return m; };
    std::vector<std::pair<long, uint64_t>> core_keys, pkg_keys;   /* key -> mask */
    for (int i = 0; i < nt->n; i++) {
        char p[160];
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", ids[i]);
        long pkg = read_int_file(p, 0);
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpu_capacity", ids[i]);
        cap.push_back(read_int_file(p, -1));
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/core_id", ids[i]);
        long core = read_int_file(p, i) + pkg * 65536;
        bool found = false;
        for (auto &k : core_keys) if (k.first == core) { k.second |= bit(i); found = true; }
        if (!found) core_keys.push_back({ core, bit(i) });
        found = false;
        for (auto &k : pkg_keys) if (k.first == pkg) { k.second |= bit(i); found = true; }
        if (!found) pkg_keys.push_back({ pkg, bit(i) });
        for (int c = 0; c < 8; c++) {
            char base[160], v[64];
            snprintf(base, sizeof base, "/sys/devices/system/cpu/cpu%d/cache/index%d/", ids[i], c);
            std::string b(base);
            if (!read_str_file((b + "level").c_str(), v, sizeof v)) break;
            topo_cache tc = {};
            tc.level = atoi(v);
            tc.type = read_str_file((b + "type").c_str(), v, sizeof v) ? (!strcmp(v, "Data") ? 2 : !strcmp(v, "Instruction") ? 1 : 0) : 0;
            if (read_str_file((b + "size").c_str(), v, sizeof v)) { tc.size = (DWORD)atoi(v); if (strchr(v, 'K')) tc.size *= 1024; else if (strchr(v, 'M')) tc.size *= 1024 * 1024; }
            tc.line = (DWORD)read_int_file((b + "coherency_line_size").c_str(), 64);
            tc.ways = (DWORD)read_int_file((b + "ways_of_associativity").c_str(), 8);
            char list[1024];
            tc.mask = read_str_file((b + "shared_cpu_list").c_str(), list, sizeof list) ? mask_of_list(list) : bit(i);
            bool dup = false;
            for (auto &x : nt->caches) if (x.level == tc.level && x.type == tc.type && x.mask == tc.mask) dup = true;
            if (!dup) nt->caches.push_back(tc);
        }
    }
    /* EfficiencyClass: the rank of the core's capacity among the distinct capacities (0: slowest) */
    std::vector<long> caps;
    for (long c : cap) if (c >= 0) { bool dup = false; for (long x : caps) dup |= x == c; if (!dup) caps.push_back(c); }
    for (auto &k : core_keys) {
        nt->cores.push_back(k.second); nt->smt.push_back(__builtin_popcountll(k.second) > 1);
        long c = cap[__builtin_ctzll(k.second)]; BYTE rank = 0;
        if (c >= 0) for (long x : caps) rank += x < c;
        nt->eff.push_back(rank);
    }
    for (auto &k : pkg_keys) nt->packages.push_back(k.second);
    for (int nn = 0; nn < 64; nn++) {
        char p[96]; snprintf(p, sizeof p, "/sys/devices/system/node/node%d/cpulist", nn);
        if (!read_str_file(p, buf, sizeof buf)) continue;
        while ((int)nt->nodes.size() < nn) nt->nodes.push_back(0);
        nt->nodes.push_back(mask_of_list(buf));
    }
    uint64_t all = nt->n >= 64 ? ~0ull : bit(nt->n) - 1;
    if (nt->nodes.empty()) nt->nodes.push_back(all);
    return nt;
}
/* SYSTEM_LOGICAL_PROCESSOR_INFORMATION: { ULONG_PTR mask; DWORD relationship; union (16 bytes, 8-aligned) } */
static WINAPI BOOL tt_GetLogicalProcessorInformation(void *buf, DWORD *len)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const topo &t = get_topo();
    const DWORD esz = TT_64 ? 32 : 24, uoff = 8 + (TT_64 ? 8 : 0);
    size_t count = t.cores.size() + t.packages.size() + t.nodes.size() + t.caches.size();
    DWORD need = (DWORD)(count * esz);
    if (!buf || *len < need) { *len = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memset(buf, 0, need);
    uint8_t *e = (uint8_t *)buf;
    auto rec = [&](uint64_t mask, DWORD rel) { *(ULONG_PTR *)e = (ULONG_PTR)mask; *(DWORD *)(e + sizeof(ULONG_PTR)) = rel; uint8_t *u = e + uoff; e += esz; return u; };
    for (size_t i = 0; i < t.cores.size(); i++) { uint8_t *u = rec(t.cores[i], 0); u[0] = t.smt[i] ? 1 : 0; }   /* RelationProcessorCore, Flags LTP_PC_SMT */
    for (auto &c : t.caches) {                                                                               /* RelationCache: CACHE_DESCRIPTOR */
        uint8_t *u = rec(c.mask, 2);
        u[0] = (BYTE)c.level; u[1] = (BYTE)(c.ways > 255 ? 255 : c.ways); *(WORD *)(u + 2) = (WORD)c.line; *(DWORD *)(u + 4) = c.size; *(DWORD *)(u + 8) = (DWORD)c.type;
    }
    for (auto m : t.packages) rec(m, 3);                                                                     /* RelationProcessorPackage */
    for (size_t i = 0; i < t.nodes.size(); i++) { uint8_t *u = rec(t.nodes[i], 1); *(DWORD *)u = (DWORD)i; } /* RelationNumaNode */
    *len = need;
    return TRUE;
}
/* SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records; GROUP_AFFINITY is { KAFFINITY Mask; WORD Group; WORD Reserved[3]; } */
static WINAPI BOOL tt_GetLogicalProcessorInformationEx(int rel, void *buf, DWORD *len)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const topo &t = get_topo();
    const DWORD ga = TT_64 ? 16 : 12;                          /* sizeof(GROUP_AFFINITY) */
    const DWORD proc_sz = 32 + ga, cache_sz = 40 + ga, group_sz = 32 + (TT_64 ? 48 : 44);
    bool all = rel == 0xFFFF;
    std::vector<uint8_t> out;
    auto add = [&](DWORD r, DWORD size) { size_t o = out.size(); out.resize(o + size); *(DWORD *)&out[o] = r; *(DWORD *)&out[o + 4] = size; return o; };
    auto put_group_affinity = [&](size_t at, uint64_t mask) { *(ULONG_PTR *)&out[at] = (ULONG_PTR)mask; *(WORD *)&out[at + sizeof(ULONG_PTR)] = 0; };
    if (all || rel == 0) for (size_t i = 0; i < t.cores.size(); i++) {             /* RelationProcessorCore: PROCESSOR_RELATIONSHIP */
        size_t o = add(0, proc_sz);
        out[o + 8] = t.smt[i] ? 1 : 0;                                                /* Flags: LTP_PC_SMT */
        out[o + 9] = t.eff[i];                                                        /* EfficiencyClass */
        *(WORD *)&out[o + 30] = 1;                                                    /* GroupCount */
        put_group_affinity(o + 32, t.cores[i]);
    }
    if (all || rel == 1 || rel == 6) for (size_t i = 0; i < t.nodes.size(); i++) {  /* RelationNumaNode(Ex): NUMA_NODE_RELATIONSHIP */
        size_t o = add((DWORD)(rel == 6 ? 6 : 1), proc_sz);
        *(DWORD *)&out[o + 8] = (DWORD)i;
        *(WORD *)&out[o + 30] = 1;
        put_group_affinity(o + 32, t.nodes[i]);
    }
    if (all || rel == 2) for (auto &c : t.caches) {                                  /* RelationCache: CACHE_RELATIONSHIP */
        size_t o = add(2, cache_sz);
        out[o + 8] = (BYTE)c.level; out[o + 9] = (BYTE)(c.ways > 255 ? 255 : c.ways);
        *(WORD *)&out[o + 10] = (WORD)c.line; *(DWORD *)&out[o + 12] = c.size; *(DWORD *)&out[o + 16] = (DWORD)c.type;
        *(WORD *)&out[o + 38] = 1;
        put_group_affinity(o + 40, c.mask);
    }
    if (all || rel == 3 || rel == 5) for (auto m : t.packages) {                     /* RelationProcessorPackage / -Die */
        size_t o = add((DWORD)(rel == 5 ? 5 : 3), proc_sz);
        *(WORD *)&out[o + 30] = 1;
        put_group_affinity(o + 32, m);
    }
    if (all || rel == 4) {                                                           /* RelationGroup: GROUP_RELATIONSHIP */
        size_t o = add(4, group_sz);
        *(WORD *)&out[o + 8] = 1; *(WORD *)&out[o + 10] = 1;                          /* Maximum/ActiveGroupCount */
        out[o + 32] = (BYTE)t.n; out[o + 33] = (BYTE)t.n;                             /* Maximum/ActiveProcessorCount */
        *(ULONG_PTR *)&out[o + 32 + 40] = (ULONG_PTR)(t.n >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << t.n) - 1);
    }
    if (!all && rel != 0 && rel != 1 && rel != 2 && rel != 3 && rel != 4 && rel != 5 && rel != 6 && rel != 7) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD need = (DWORD)out.size();
    if (!buf || *len < need) { *len = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, out.data(), need);
    *len = need;
    return TRUE;
}
/* the Linux CPU behind a logical processor index (-1: none) */
int tt_topo_cpu_id(int index) { const topo &t = get_topo(); return index >= 0 && index < t.n ? t.ids[index] : -1; }
static WINAPI BOOL tt_GetSystemTimes(FILETIME *idle, FILETIME *kern, FILETIME *user)
{
    FILE *f = fopen("/proc/stat", "r"); unsigned long long u = 0, ni = 0, s = 0, id = 0;
    if (f) { if (fscanf(f, "cpu %llu %llu %llu %llu", &u, &ni, &s, &id) != 4) {} fclose(f); }
    long hz = sysconf(_SC_CLK_TCK);
    uint64_t I = id * 10000000ull / hz, K = (s + id) * 10000000ull / hz, U = (u + ni) * 10000000ull / hz;
    if (idle) { idle->dwLowDateTime = (DWORD)I; idle->dwHighDateTime = (DWORD)(I >> 32); }
    if (kern) { kern->dwLowDateTime = (DWORD)K; kern->dwHighDateTime = (DWORD)(K >> 32); }
    if (user) { user->dwLowDateTime = (DWORD)U; user->dwHighDateTime = (DWORD)(U >> 32); }
    return TRUE;
}
/* GetProcessTimes/GetThreadTimes: creation time (FILETIME, UTC) from the task's start in /proc, kernel and
 * user time in 100 ns units (getrusage for the calling process/thread, /proc ticks for others). They
 * reported creation time 0 (1601) and all CPU time as user time: 4Classic logs "login screen up
 * 13440522713044 ms after process start". */
static void put_ft(FILETIME *f, uint64_t v) { f->dwLowDateTime = (DWORD)v; f->dwHighDateTime = (DWORD)(v >> 32); }
static uint64_t tv_100ns(const struct timeval &t) { return (uint64_t)t.tv_sec * 10000000ull + (uint64_t)t.tv_usec * 10; }
/* fields 14 (utime), 15 (stime), 22 (starttime) of a /proc stat file; false when the task is gone */
static bool proc_stat_times(const char *path, uint64_t *utime, uint64_t *stime, uint64_t *start)
{
    char buf[1024];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    const char *p = strrchr(buf, ')');   /* the command name may hold spaces */
    if (!p) return false;
    /* after ")": field 3 (state), 4 (ppid), ... 14 (utime), 15 (stime), ... 22 (starttime) */
    unsigned long long v[23] = {};
    p += 2;
    while (*p == ' ') p++;
    if (*p) p++;   /* the state letter */
    for (int f = 4; f <= 22; f++) {
        char *end;
        v[f] = strtoull(p, &end, 10);
        if (end == p) return false;
        p = end;
    }
    long hz = sysconf(_SC_CLK_TCK);
    *utime = v[14] * 10000000ull / (uint64_t)hz; *stime = v[15] * 10000000ull / (uint64_t)hz;
    *start = v[22] * 10000000ull / (uint64_t)hz;
    return true;
}
/* a start time in ticks since boot as a FILETIME */
static uint64_t boot_to_filetime(uint64_t since_boot)
{
    struct timespec now, boot;
    clock_gettime(CLOCK_REALTIME, &now); clock_gettime(CLOCK_BOOTTIME, &boot);
    uint64_t real = (uint64_t)now.tv_sec * 10000000ull + (uint64_t)now.tv_nsec / 100 + 116444736000000000ull;
    uint64_t up = (uint64_t)boot.tv_sec * 10000000ull + (uint64_t)boot.tv_nsec / 100;
    return real - up + since_boot;
}
static WINAPI BOOL tt_GetProcessTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    if (!c || !e || !k || !u) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD pid;
    if (h == (HANDLE)(LONG_PTR)-1) pid = (DWORD)getpid();
    else if (!(pid = ((DWORD (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "GetProcessId"))(h))) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    char path[64]; snprintf(path, sizeof path, "/proc/%u/stat", pid);
    uint64_t ut = 0, kt = 0, start = 0;
    bool alive = proc_stat_times(path, &ut, &kt, &start);
    if (pid == (DWORD)getpid()) { struct rusage r; if (!getrusage(RUSAGE_SELF, &r)) { ut = tv_100ns(r.ru_utime); kt = tv_100ns(r.ru_stime); } }
    put_ft(c, alive ? boot_to_filetime(start) : 0); put_ft(e, 0); put_ft(k, kt); put_ft(u, ut);
    return TRUE;
}
static WINAPI BOOL tt_GetThreadTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    if (!c || !e || !k || !u) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD tid;
    bool self = h == (HANDLE)(LONG_PTR)-2;
    if (self) tid = (DWORD)syscall(SYS_gettid);
    else {
        tt::Ref o = tt::handle(h, TT_OBJ_THREAD);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (tt_thread_obj_remote(o.get())) {   /* a child's primary thread: its task in that process */
            uint64_t ut = 0, kt = 0, start = 0;
            DWORD rtid = tt_rthread_tid(o.get());
            char path[80]; snprintf(path, sizeof path, "/proc/%d/task/%u/stat", (int)o->u.thread.proc->u.process.pid, (unsigned)rtid);
            bool alive = rtid && proc_stat_times(path, &ut, &kt, &start);
            put_ft(c, alive ? boot_to_filetime(start) : 0); put_ft(e, 0); put_ft(k, kt); put_ft(u, ut);
            return TRUE;
        }
        tid = (DWORD)__atomic_load_n(&o->u.thread.t->tid, __ATOMIC_ACQUIRE);
        if (tid == (DWORD)syscall(SYS_gettid)) self = true;
    }
    uint64_t ut = 0, kt = 0, start = 0;
    bool alive = false;
    if (tid) { char path[80]; snprintf(path, sizeof path, "/proc/self/task/%u/stat", tid); alive = proc_stat_times(path, &ut, &kt, &start); }
    else {   /* created, not running yet: created now */
        struct timespec b; clock_gettime(CLOCK_BOOTTIME, &b);
        start = (uint64_t)b.tv_sec * 10000000ull + (uint64_t)b.tv_nsec / 100; alive = true;
    }
    if (self) { struct rusage r; if (!getrusage(RUSAGE_THREAD, &r)) { ut = tv_100ns(r.ru_utime); kt = tv_100ns(r.ru_stime); } }
    put_ft(c, alive ? boot_to_filetime(start) : 0); put_ft(e, 0); put_ft(k, kt); put_ft(u, ut);
    return TRUE;
}
typedef struct { ULONGLONG ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; } IO_COUNTERS;
/* /proc/<pid>/io: read/write system calls and bytes (rchar/wchar count every read and write, as
 * Windows' counters do, not only the ones that reached the disk) */
static WINAPI BOOL tt_GetProcessIoCounters(HANDLE h, IO_COUNTERS *io)
{
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    static gpi_t gpi; if (!gpi) gpi = (gpi_t)tt_builtin_lookup("kernel32", "GetProcessId");
    DWORD pid = h == (HANDLE)(LONG_PTR)-1 ? (DWORD)getpid() : gpi(h);
    if (!pid) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!io) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    char p[48]; snprintf(p, sizeof p, "/proc/%u/io", (unsigned)pid);
    FILE *f = fopen(p, "re");
    if (!f) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    memset(io, 0, sizeof *io);
    char line[128]; unsigned long long v;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "rchar: %llu", &v) == 1) io->ReadTransferCount = v;
        else if (sscanf(line, "wchar: %llu", &v) == 1) io->WriteTransferCount = v;
        else if (sscanf(line, "syscr: %llu", &v) == 1) io->ReadOperationCount = v;
        else if (sscanf(line, "syscw: %llu", &v) == 1) io->WriteOperationCount = v;
    }
    fclose(f);
    return TRUE;
}
/* FIRMWARE_TYPE: FirmwareTypeBios 1, FirmwareTypeUefi 2 */
static WINAPI BOOL tt_GetFirmwareType(DWORD *type)
{
    if (!type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *type = access("/sys/firmware/efi", F_OK) == 0 ? 2 : 1;
    return TRUE;
}
static WINAPI BOOL tt_SetThreadExecutionState(DWORD s) { extern void tt_wl_idle_inhibit(bool on); tt_wl_idle_inhibit((s & 0x3) != 0 && (s & 0x80000000)); return TRUE; }

/* ------------------------------------------------------------------ NLS / strings */
/* The code page tables, GetACP and the code page queries live in codepage.cpp; UTF-8 is here. */
#define CP_ACP 0
#define CP_UTF8 65001


/* ---- UTF-8 <-> UTF-16 with Windows' rules (the RtlUTF8ToUnicodeN / RtlUnicodeToUTF8N vectors in Wine's
 * ntdll rtlstr.c tests, observed on Windows 10): an unpaired surrogate becomes U+FFFD (EF BF BD); an
 * invalid UTF-8 sequence (overlong, encoded surrogate, beyond U+10FFFF, stray continuation byte, cut
 * short) becomes one U+FFFD per invalid prefix and decoding resumes at the first byte that does not
 * belong to it. MB_ERR_INVALID_CHARS / WC_ERR_INVALID_CHARS turn either into ERROR_NO_UNICODE_TRANSLATION.
 * A too-small buffer gets what fits (never half a character) and ERROR_INSUFFICIENT_BUFFER. Before, an
 * unpaired surrogate came out as CESU bytes (ED A0 80) and invalid UTF-8 decoded as garbage code points. */
static unsigned utf8_decode(unsigned char ch, const unsigned char **str, const unsigned char *end)
{
    /* continuation bytes after a lead byte 0xC0-0xFF */
    static const unsigned char follow[64] = {
        0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, 3,3,3,3,3,0,0,0,0,0,0,0,0,0,0,0 };
    static const unsigned char mask[4] = { 0x7f, 0x1f, 0x0f, 0x07 };
    if (ch < 0xC0) return ~0u;                       /* a continuation byte on its own */
    unsigned len = follow[ch - 0xC0], res = ch & mask[len], c;
    const unsigned char *s = *str;
    auto next = [&]() { return s < end && (c = *s ^ 0x80u) < 0x40; };
    switch (len) {
    case 3:
        if (!next()) break;
        res = (res << 6) | c; s++;
        if (res < 0x10) break;                        /* overlong */
        /* fall through */
    case 2:
        if (!next()) break;
        res = (res << 6) | c;
        if (res >= 0x110000 >> 6) break;              /* beyond U+10FFFF: this byte starts anew */
        s++;
        if (res < 0x20) break;                        /* overlong */
        if (res >= 0xd800 >> 6 && res <= 0xdfff >> 6) break;   /* an encoded surrogate */
        /* fall through */
    case 1:
        if (!next()) break;
        res = (res << 6) | c; s++;
        if (res < 0x80) break;                        /* overlong */
        *str = s;
        return res;
    }
    *str = s;
    return ~0u;
}
/* ASCII runs go 8 characters at a time with SSE2 (the common case; the conversions run on every A-API call
 * of a program and must not be slower than the old lenient ones). Locals instead of *invalid: stores
 * through the char/WCHAR output may alias it and would force reloads. */
/* no_sanitize_address: len_a/len_w read whole aligned words past the terminator on purpose (make asan) */
__attribute__((no_sanitize_address)) static inline uint64_t load8(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
/* strlen / wcslen for srclen -1 without a call into SysV libc (which would make the ms_abi exports
 * spill xmm6-15 on every call): aligned 8-byte words never cross into an unmapped page */
static inline int len_a(const char *s)
{
    const char *p = s;
    for (; (uintptr_t)p & 7; p++) if (!*p) return (int)(p - s);
    for (;; p += 8) {
        uint64_t v = load8(p);
        if ((v - 0x0101010101010101ull) & ~v & 0x8080808080808080ull) break;
    }
    while (*p) p++;
    return (int)(p - s);
}
static inline int len_w(const WCHAR *s)
{
    const WCHAR *p = s;
    if ((uintptr_t)p & 1) { while (*p) p++; return (int)(p - s); }   /* a misaligned string: plain loop */
    for (; (uintptr_t)p & 7; p++) if (!*p) return (int)(p - s);
    for (;; p += 4) {
        uint64_t v = load8(p);
        if ((v - 0x0001000100010001ull) & ~v & 0x8000800080008000ull) break;
    }
    while (*p) p++;
    return (int)(p - s);
}
/* the UTF-16 length (out NULL) or the converted text; -1: out too small (what fits is written) */
static int utf8_to_wide(const char *src, int n, WCHAR *out, int outlen, bool *invalid)
{
    const unsigned char *p = (const unsigned char *)src, *e = p + n;
    int k = 0;
    bool bad = false;
    while (p < e) {
        if (e - p >= 8) {
            __m128i v = _mm_loadl_epi64((const __m128i *)p);
            if (!(_mm_movemask_epi8(v) & 0xFF)) {
                if (out) {
                    if (outlen - k < 8) { for (; k < outlen; k++) out[k] = *p++; return -1; }
                    _mm_storeu_si128((__m128i *)(out + k), _mm_unpacklo_epi8(v, _mm_setzero_si128()));
                }
                p += 8; k += 8;
                continue;
            }
        }
        unsigned char ch = *p++;
        unsigned cp = ch < 0x80 ? ch : utf8_decode(ch, &p, e);
        if (cp == ~0u) { cp = 0xFFFD; bad = true; }
        if (cp < 0x10000) {
            if (out) { if (k >= outlen) { *invalid |= bad; return -1; } out[k] = (WCHAR)cp; }
            k++;
        } else {
            if (out) {
                if (outlen - k < 2) { *invalid |= bad; return -1; }
                out[k] = (WCHAR)(0xD800 + ((cp - 0x10000) >> 10)); out[k + 1] = (WCHAR)(0xDC00 + (cp & 0x3FF));
            }
            k += 2;
        }
    }
    *invalid |= bad;
    return k;
}
static int wide_to_utf8(const WCHAR *w, int n, char *out, int outlen, bool *invalid)
{
    int k = 0, i = 0;
    bool bad = false;
    while (i < n) {
        if (n - i >= 8) {
            __m128i v = _mm_loadu_si128((const __m128i *)(w + i));
            if (_mm_movemask_epi8(_mm_cmpeq_epi16(_mm_and_si128(v, _mm_set1_epi16((short)0xFF80)), _mm_setzero_si128())) == 0xFFFF) {
                if (out) {
                    if (outlen - k < 8) { while (k < outlen) out[k++] = (char)w[i++]; return -1; }
                    _mm_storel_epi64((__m128i *)(out + k), _mm_packus_epi16(v, v));
                }
                i += 8; k += 8;
                continue;
            }
        }
        unsigned c = w[i++];
        int m;
        if (c < 0x80) m = 1;
        else if (c < 0x800) m = 2;
        else if (c < 0xD800 || c >= 0xE000) m = 3;
        else if (c < 0xDC00 && i < n && w[i] >= 0xDC00 && w[i] < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (w[i++] - 0xDC00u); m = 4; }
        else { c = 0xFFFD; bad = true; m = 3; }   /* unpaired surrogate */
        if (out) {
            if (outlen - k < m) { *invalid |= bad; return -1; }
            char *o = out + k;
            switch (m) {
            case 1: o[0] = (char)c; break;
            case 2: o[0] = (char)(0xC0 | (c >> 6)); o[1] = (char)(0x80 | (c & 0x3F)); break;
            case 3: o[0] = (char)(0xE0 | (c >> 12)); o[1] = (char)(0x80 | ((c >> 6) & 0x3F)); o[2] = (char)(0x80 | (c & 0x3F)); break;
            default: o[0] = (char)(0xF0 | (c >> 18)); o[1] = (char)(0x80 | ((c >> 12) & 0x3F)); o[2] = (char)(0x80 | ((c >> 6) & 0x3F)); o[3] = (char)(0x80 | (c & 0x3F));
            }
        }
        k += m;
    }
    *invalid |= bad;
    return k;
}

#define MB_ERR_INVALID_CHARS_ 0x08
#ifndef ERROR_NO_UNICODE_TRANSLATION
#define ERROR_NO_UNICODE_TRANSLATION 1113
#endif
#define WC_ERR_INVALID_CHARS_ 0x80
/* Checks in Windows' order (Wine's codepage.c tests): parameters, the code page, then the flags. The
 * flags every code page knows are accepted for UTF-8 too (Windows 10 1709+): programs pass
 * WC_NO_BEST_FIT_CHARS or MB_PRECOMPOSED with CP_ACP, which may be UTF-8. Table code pages are in
 * codepage.cpp; CP_SYMBOL (42) maps bytes from 0x20 up to U+F020-U+F0FF. */
static WINAPI __attribute__((noinline)) int mb2wc_other(UINT cp, DWORD flags, const char *s, int n, LPWSTR out, int outlen)
{
    if (cp == 42) {
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        if (!outlen) return n;
        int k = n < outlen ? n : outlen;
        for (int i = 0; i < k; i++) { unsigned char c = (unsigned char)s[i]; out[i] = c < 0x20 ? c : (WCHAR)(c + 0xF000); }
        if (k < n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    if (cp == 65000) {   /* UTF-7: no flags at all, not even MB_PRECOMPOSED */
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        int k = tt_utf7_mbstowcs(s, n, out, outlen);
        if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if ((flags & ~0xFu) || (flags & 3) == 3) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }   /* MB_PRECOMPOSED with MB_COMPOSITE too (bug: accepted) */
    int k = tt_cp_mbstowcs(t, flags, s, n, out, outlen);
    if (k == -1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (k == -2) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
    return k;
}
static WINAPI int tt_MultiByteToWideChar(UINT cp, DWORD flags, LPCSTR s, int slen, LPWSTR out, int outlen)
{
    if (!s || !slen || (!out && outlen) || outlen < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    int n = slen < 0 ? len_a(s) + 1 : slen;
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp != CP_UTF8) {
        if (const cp_table *t = cp == tt_acp ? tt_acp_table : nullptr) {   /* the ANSI code page: no lookup */
            if ((flags & ~0xFu) || (flags & 3) == 3) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }   /* MB_PRECOMPOSED with MB_COMPOSITE too */
            int k = tt_cp_mbstowcs(t, flags, s, n, out, outlen);
            if (k >= 0) return k;
            tt_set_last_error(k == -1 ? ERROR_INSUFFICIENT_BUFFER : ERROR_NO_UNICODE_TRANSLATION);
            return 0;
        }
        return mb2wc_other(cp, flags, s, n, out, outlen);
    }
    if (flags & ~0xFu /* PRECOMPOSED COMPOSITE USEGLYPHCHARS ERR_INVALID_CHARS */) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    bool invalid = false;
    int k = utf8_to_wide(s, n, outlen ? out : NULL, outlen, &invalid);
    if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (invalid && (flags & MB_ERR_INVALID_CHARS_)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
    return k;
}
/* DISCARDNS SEPCHARS DEFAULTCHAR ERR_INVALID_CHARS COMPOSITECHECK NO_BEST_FIT_CHARS */
#define WC_FLAGS_ (0x10u | 0x20u | 0x40u | 0x80u | 0x200u | 0x400u)
static WINAPI __attribute__((noinline)) int wc2mb_other(UINT cp, DWORD flags, LPCWSTR w, int n, LPSTR out, int outlen, LPCSTR def, BOOL *used)
{
    if (cp == 42) {
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        if (def || used) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!outlen) return n;
        int k = n < outlen ? n : outlen;
        for (int i = 0; i < k; i++) {
            if (w[i] < 0x20) out[i] = (char)w[i];
            else if (w[i] >= 0xF020 && w[i] < 0xF100) out[i] = (char)(w[i] - 0xF000);
            else { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
        }
        if (k < n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    if (cp == 65000) {   /* UTF-7: no default character, no flags */
        if (def || used) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
        int k = tt_utf7_wcstombs(w, n, out, outlen);
        if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        return k;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (flags & ~WC_FLAGS_) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    int k = tt_cp_wcstombs(t, flags, w, n, out, outlen, def, used);
    if (k < 0) { tt_set_last_error(k == -3 ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERROR_INSUFFICIENT_BUFFER); return 0; }
    return k;
}
static WINAPI int tt_WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR w, int wlen, LPSTR out, int outlen, LPCSTR def, BOOL *used)
{
    if (!w || !wlen || (!out && outlen) || outlen < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    int n = wlen < 0 ? len_w(w) + 1 : wlen;
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp != CP_UTF8) {
        if (const cp_table *t = cp == tt_acp ? tt_acp_table : nullptr) {
            if (flags & ~WC_FLAGS_) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
            int k = tt_cp_wcstombs(t, flags, w, n, out, outlen, def, used);
            if (k >= 0) return k;
            tt_set_last_error(k == -3 ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        return wc2mb_other(cp, flags, w, n, out, outlen, def, used);
    }
    if (flags & ~WC_FLAGS_) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    if (used) *used = FALSE;
    bool invalid = false;
    int k = wide_to_utf8(w, n, outlen ? out : NULL, outlen, &invalid);
    if (k < 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (invalid && (flags & WC_ERR_INVALID_CHARS_)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION); return 0; }
    if (invalid && used) *used = TRUE;
    return k;
}

/* the locale functions live in nls.cpp */

/* Unicode case mapping, independent of the process locale (which may be "C", where towupper only
 * maps ASCII): the "C.UTF-8" locale object. Before, LCMapString, CompareString(NORM_IGNORECASE) and
 * CharUpper/LowerW left letters such as U+00E9 alone. */
static locale_t utf8_locale_slow()
{
    static locale_t loc;
    locale_t l = __atomic_load_n(&loc, __ATOMIC_ACQUIRE);
    if (l) return l;
    locale_t n = newlocale(LC_CTYPE_MASK, "C.UTF-8", (locale_t)0);
    if (!n) return (locale_t)0;
    locale_t expected = (locale_t)0;
    if (!__atomic_compare_exchange_n(&loc, &expected, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { freelocale(n); n = expected; }
    return n;
}
static WCHAR uni_case(WCHAR c, bool upper)
{
    if (c < 0x80) return upper ? (WCHAR)(c >= 'a' && c <= 'z' ? c - 32 : c) : (WCHAR)(c >= 'A' && c <= 'Z' ? c + 32 : c);
    locale_t l = utf8_locale_slow();
    wint_t r = !l ? c : upper ? towupper_l(c, l) : towlower_l(c, l);
    return r <= 0xFFFF ? (WCHAR)r : c;
}
static int wcsncmp_ci(const WCHAR *a, int la, const WCHAR *b, int lb, bool ci)
{
    int n = la < lb ? la : lb;
    for (int i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (ci) { x = uni_case(x, true); y = uni_case(y, true); }   /* bug: lower case; Windows compares RtlUpcaseUnicodeChar ('_' < 'a') */
        if (x != y) return x < y ? -1 : 1;
    }
    return la < lb ? -1 : la > lb;
}
static WINAPI int tt_CompareStringOrdinal(LPCWSTR a, int la, LPCWSTR b, int lb, BOOL ci)
{
    if (!a || !b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* crashed on NULL before */
    if (la < 0) la = (int)tt_wcslen(a);
    if (lb < 0) lb = (int)tt_wcslen(b);
    return wcsncmp_ci(a, la, b, lb, ci) + 2;
}
/* ntdll's single-character case mapping (CompareStringOrdinal's ignore-case is RtlUpcaseUnicodeChar) */
static WINAPI WCHAR tt_RtlUpcaseUnicodeChar(WCHAR c) { return uni_case(c, true); }
static WINAPI WCHAR tt_RtlDowncaseUnicodeChar(WCHAR c) { return uni_case(c, false); }
static WINAPI LPWSTR tt_CharUpperW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = uni_case(*p, true); return s; } return (LPWSTR)(uintptr_t)uni_case((WCHAR)(uintptr_t)s, true); }
static WINAPI LPWSTR tt_CharLowerW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = uni_case(*p, false); return s; } return (LPWSTR)(uintptr_t)uni_case((WCHAR)(uintptr_t)s, false); }
/* the ANSI code page's case pairs (a single character when the high word is 0) */
static WINAPI LPSTR tt_CharUpperA(LPSTR s) { if ((uintptr_t)s >> 16) { tt_acp_case(s, strlen(s), true); return s; } return (LPSTR)(uintptr_t)tt_acp_upper((unsigned char)(uintptr_t)s); }
static WINAPI LPSTR tt_CharLowerA(LPSTR s) { if ((uintptr_t)s >> 16) { tt_acp_case(s, strlen(s), false); return s; } return (LPSTR)(uintptr_t)tt_acp_lower((unsigned char)(uintptr_t)s); }

static WINAPI int tt_lstrlenA(LPCSTR s) { return s ? (int)strlen(s) : 0; }
static WINAPI int tt_lstrlenW(LPCWSTR s) { return (int)tt_wcslen(s); }
static WINAPI LPSTR tt_lstrcpyA(LPSTR d, LPCSTR s) { return strcpy(d, s); }
static WINAPI LPWSTR tt_lstrcpyW(LPWSTR d, LPCWSTR s) { memcpy(d, s, (tt_wcslen(s) + 1) * 2); return d; }
static WINAPI LPSTR tt_lstrcpynA(LPSTR d, LPCSTR s, int n) { if (n <= 0) return d; strncpy(d, s, n - 1); d[n - 1] = 0; return d; }
static WINAPI LPWSTR tt_lstrcpynW(LPWSTR d, LPCWSTR s, int n) { int i = 0; for (; i < n - 1 && s[i]; i++) d[i] = s[i]; if (n > 0) d[i] = 0; return d; }
static WINAPI LPSTR tt_lstrcatA(LPSTR d, LPCSTR s) { return strcat(d, s); }
static WINAPI LPWSTR tt_lstrcatW(LPWSTR d, LPCWSTR s) { tt_lstrcpyW(d + tt_wcslen(d), s); return d; }

/* ------------------------------------------------------------------ debugging / console */

static void debug_string(const char *u)   /* UTF-8 */
{
    tt_log("OutputDebugString: %s%s", u ? u : "(null)", (u && *u && u[strlen(u) - 1] == '\n') ? "" : "\n");
    static int dumps;
    if (getenv("TITANIA_RELAY") && dumps++ < 3) { extern void tt_relay_dump(int n); tt_relay_dump(60); }
}
/* with a debugger attached the string reaches it (OUTPUT_DEBUG_STRING_EVENT, debugapi.cpp) */
static __attribute__((noinline)) void ods_debugger(LPCSTR a, LPCWSTR w) { tt_dbg_output(a, w); }
static WINAPI void tt_OutputDebugStringA(LPCSTR s) { if (tt_dbg_on && s) ods_debugger(s, nullptr); if (tt_debug) debug_string(tt::AU(s)); }   /* the ANSI code page, logged as UTF-8 */
/* bug: the UTF-8 copy went through the A function and was converted from the ANSI code page again */
static WINAPI void tt_OutputDebugStringW(LPCWSTR s) { if (tt_dbg_on && s) ods_debugger(nullptr, s); if (tt_debug) { char *a = s ? tt_w2u(s, -1) : nullptr; debug_string(a); free(a); } }
/* PEB.BeingDebugged, as Windows reads it: set while a Windows debugger is attached through the debugger API (never for
 * a Linux tracer) */
static WINAPI BOOL tt_IsDebuggerPresent(void) { return *(volatile uint8_t *)(tt_peb + PEB_BeingDebugged) != 0; }
/* ProcessDebugPort of the process (another Titania process answers for itself) */
static WINAPI BOOL tt_CheckRemoteDebuggerPresent(HANDLE h, BOOL *p)
{
    if (!h || !p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool dbg, only;
    if (!tt_dbg_query(h, &dbg, &only)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *p = dbg;
    return TRUE;
}
static WINAPI void tt_DebugBreak(void) { __asm__ volatile("int3"); }
/* A handle is a console only when it refers to a terminal: 'i' for the input side, 'o' for output.
 * Redirected handles (files, pipes) must fail the console calls, as on Windows: runtimes such as
 * CPython and .NET pick console or file I/O from GetConsoleMode/GetNumberOfConsoleInputEvents. */
static int console_kind(HANDLE h);
int tt_console_kind(HANDLE h) { return console_kind(h); }
/* a terminal handle ('i'/'o') */
int tt_console_tty_kind(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-10 || h == (HANDLE)(LONG_PTR)-11 || h == (HANDLE)(LONG_PTR)-12) h = tt_std_handle(-(int)(LONG_PTR)h - 10);
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o || o->u.file.fd < 0 || !isatty(o->u.file.fd)) return 0;
    if (o->u.file.fd == 0) return 'i';
    if (o->u.file.fd <= 2) return 'o';
    int fl = fcntl(o->u.file.fd, F_GETFL);
    return (fl & O_ACCMODE) == O_RDONLY ? 'i' : 'o';
}
/* terminal handles and off-screen screen buffers (console_output.cpp) */
static int console_kind(HANDLE h)
{
    extern int tt_console_buffer_kind(HANDLE h);
    if (int k = tt_console_buffer_kind(h)) return k;
    return tt_console_tty_kind(h);
}
static DWORD console_input_mode = 0x1F7, console_output_mode = 0x7;   /* defaults; output includes VIRTUAL_TERMINAL_PROCESSING */
DWORD tt_console_input_mode(void) { return console_input_mode; }
static WINAPI BOOL tt_GetConsoleMode(HANDLE h, DWORD *m)
{
    int k = console_kind(h);
    if (!k || !m) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    extern bool tt_console_buffer_mode(HANDLE h, DWORD *get, const DWORD *set);
    if (k == 'o' && tt_console_buffer_mode(h, m, nullptr)) return TRUE;
    *m = k == 'i' ? console_input_mode : console_output_mode;
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleMode(HANDLE h, DWORD m)
{
    int k = console_kind(h);
    if (!k) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    extern bool tt_console_buffer_mode(HANDLE h, DWORD *get, const DWORD *set);
    if (k == 'i') console_input_mode = m; else { console_output_mode = m; tt_console_buffer_mode(h, nullptr, &m); }
    return TRUE;
}
static WINAPI HWND tt_GetConsoleWindow(void) { return NULL; }
static WINAPI BOOL tt_AllocConsole(void) { return TRUE; }
static WINAPI BOOL tt_FreeConsole(void) { return TRUE; }
static WINAPI BOOL tt_AttachConsole(DWORD p) { (void)p; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }   /* no console to attach to (GetConsoleWindow is NULL) */
/* terminals select text themselves: the console never has a selection (CONSOLE_SELECTION_INFO) */
static WINAPI BOOL tt_GetConsoleSelectionInfo(void *info)
{
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(info, 0, 16);                  /* dwFlags = CONSOLE_NO_SELECTION, anchor and rectangle 0 */
    return TRUE;
}

/* ------------------------------------------------------------------ misc */

static WINAPI void *tt_EncodePointer(void *p) { return p; }
static WINAPI void *tt_DecodePointer(void *p) { return p; }
static WINAPI void *tt_EncodeSystemPointer(void *p) { return p; }
static WINAPI void *tt_DecodeSystemPointer(void *p) { return p; }
static WINAPI void *tt_RtlEncodePointer(void *p) { return p; }
static WINAPI void *tt_RtlDecodePointer(void *p) { return p; }
/* RtlCaptureStackBackTrace: seh_asm.S captures the caller's registers and calls this. x86-64 unwinds
 * through the PE unwind tables (a frame without one is a leaf); i386 follows the EBP chain like Windows.
 * The walk stays inside the thread's stack and stops at the first frame outside any module. */
extern "C" WINAPI USHORT tt_backtrace_from(void *ctxp, ULONG skip, ULONG n, void **frames, ULONG *hash)
{
    ULONG_PTR lo = TEB_FIELD(ULONG_PTR, TEB_StackLimit), hi = TEB_FIELD(ULONG_PTR, TEB_StackBase);
    USHORT got = 0;
    ULONG sum = 0;
    if (!frames) n = 0;
#ifdef __x86_64__
    CONTEXT *ctx = (CONTEXT *)ctxp;
    typedef RUNTIME_FUNCTION *(WINAPI *lookup_t)(DWORD64, DWORD64 *, void *);
    typedef void *(WINAPI *unwind_t)(DWORD, DWORD64, DWORD64, RUNTIME_FUNCTION *, CONTEXT *, void **, DWORD64 *, void *);
    static lookup_t lookup; static unwind_t unwind;
    if (!lookup) { lookup = (lookup_t)tt_builtin_lookup("kernel32", "RtlLookupFunctionEntry"); unwind = (unwind_t)tt_builtin_lookup("kernel32", "RtlVirtualUnwind"); }
    for (ULONG i = 0; got < n && i < skip + n; i++) {
        DWORD64 pc = ctx->Rip;
        if (!pc || !tt_find_module_by_addr((void *)pc)) break;
        if (i >= skip) { frames[got++] = (void *)pc; sum += (ULONG)pc; }
        DWORD64 base = 0, frame = 0; void *data;
        RUNTIME_FUNCTION *fe = lookup(pc, &base, nullptr);
        if (fe) unwind(0, base, pc, fe, ctx, &data, &frame, nullptr);
        else { if (ctx->Rsp < lo || ctx->Rsp + 8 > hi) break; ctx->Rip = *(DWORD64 *)ctx->Rsp; ctx->Rsp += 8; }
        if (ctx->Rsp < lo || ctx->Rsp > hi) break;
    }
#else
    ULONG_PTR *r = (ULONG_PTR *)ctxp;                    /* [0] = caller's EBP, [1] = return address */
    ULONG_PTR ebp = r[0], pc = r[1];
    for (ULONG i = 0; got < n && i < skip + n; i++) {
        if (!pc || !tt_find_module_by_addr((void *)pc)) break;
        if (i >= skip) { frames[got++] = (void *)pc; sum += (ULONG)pc; }
        if (ebp < lo || ebp + 8 > hi || (ebp & 3)) break;
        pc = ((ULONG_PTR *)ebp)[1];
        ULONG_PTR next = ((ULONG_PTR *)ebp)[0];
        if (next <= ebp) break;                            /* frames grow upwards */
        ebp = next;
    }
#endif
    if (hash) *hash = sum;
    return got;
}
extern "C" WINAPI USHORT tt_RtlCaptureStackBackTrace(ULONG skip, ULONG n, void **bt, ULONG *hash);   /* seh_asm.S */
static WINAPI void tt_RtlZeroMemory(void *d, SIZE_T n) { memset(d, 0, n); }
static WINAPI void tt_RtlFillMemory(void *d, SIZE_T n, BYTE v) { memset(d, v, n); }
static WINAPI void tt_RtlMoveMemory(void *d, const void *s, SIZE_T n) { memmove(d, s, n); }
static WINAPI void tt_RtlCopyMemory(void *d, const void *s, SIZE_T n) { memmove(d, s, n); }
static WINAPI SIZE_T tt_RtlCompareMemory(const void *a, const void *b, SIZE_T n) { SIZE_T i = 0; while (i < n && ((const BYTE *)a)[i] == ((const BYTE *)b)[i]) i++; return i; }
static WINAPI void tt_RtlInitUnicodeString(UNICODE_STRING *u, LPCWSTR s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(tt_wcslen(s) * 2); u->MaximumLength = s ? u->Length + 2 : 0; }
static WINAPI BOOL tt_QueryThreadCycleTime(HANDLE h, ULONG64 *c) { (void)h; *c = __builtin_ia32_rdtsc(); return TRUE; }
static WINAPI BOOL tt_QueryProcessCycleTime(HANDLE h, ULONG64 *c) { (void)h; *c = __builtin_ia32_rdtsc(); return TRUE; }
static WINAPI BOOL tt_GetPhysicallyInstalledSystemMemory(ULONGLONG *kb) { struct sysinfo si; sysinfo(&si); *kb = (ULONGLONG)si.totalram * si.mem_unit / 1024; return TRUE; }
/* not booted from a VHD; Wine's version reports failure instead */
static WINAPI BOOL tt_IsNativeVhdBoot(BOOL *native)
{
    if (!native) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *native = FALSE;
    return TRUE;
}
static WINAPI BOOL tt_SetProcessDEPPolicy(DWORD f) { (void)f; return TRUE; }
static WINAPI BOOL tt_SetProcessWorkingSetSize(HANDLE h, SIZE_T a, SIZE_T b) { (void)h; (void)a; (void)b; return TRUE; }
static WINAPI BOOL tt_SetProcessPriorityBoost(HANDLE h, BOOL b) { (void)h; (void)b; return TRUE; }
static WINAPI LONG tt_EventRegister(const void *g, void *cb, void *ctx, ULONGLONG *h) { (void)g; (void)cb; (void)ctx; *h = 1; return 0; }
static WINAPI LONG tt_EventUnregister(ULONGLONG h) { (void)h; return 0; }
static WINAPI LONG tt_EventWriteTransfer(ULONGLONG h, const void *d, const void *a, const void *r, ULONG n, void *data) { (void)h; (void)d; (void)a; (void)r; (void)n; (void)data; return 0; }
static WINAPI LONG tt_EventSetInformation(ULONGLONG h, int c, void *i, ULONG l) { (void)h; (void)c; (void)i; (void)l; return 0; }
static WINAPI BOOL tt_EventEnabled(ULONGLONG h, const void *d) { (void)h; (void)d; return FALSE; }
static WINAPI BOOL tt_EventProviderEnabled(ULONGLONG h, BYTE l, ULONGLONG k) { (void)h; (void)l; (void)k; return FALSE; }

/* bcrypt / advapi32 RNG used by CRTs and DXVK's hashing seeds */
static WINAPI BOOLEAN tt_SystemFunction036(void *buf, ULONG n) { return syscall(SYS_getrandom, buf, n, 0) == (long)n; }
static WINAPI BOOL tt_ProcessPrng(BYTE *buf, SIZE_T n) { return syscall(SYS_getrandom, buf, n, 0) == (long)n; }


TT_EXPORTS("kernel32", k32misc,
    TT_X(GetLastError), TT_X(SetLastError), TT_X(RestoreLastError), TT_X(SetErrorMode), TT_X(GetErrorMode), TT_X(GetThreadErrorMode), TT_X(SetThreadErrorMode), TT_X(RtlNtStatusToDosError),
    TT_X(VirtualAlloc), TT_X(VirtualAllocEx), TT_X(VirtualFree), TT_X(VirtualFreeEx),
    TT_X(VirtualProtect), TT_X(VirtualProtectEx), TT_X(VirtualQuery), TT_X(VirtualQueryEx), TT_X(FlushInstructionCache), TT_X(FlushProcessWriteBuffers), TT_X(GetLargePageMinimum),
    TT_X(GetProcessHeap), TT_X(HeapCreate), TT_X(HeapDestroy), TT_X(HeapAlloc), TT_X(HeapFree), TT_X(HeapSize), TT_X(HeapReAlloc),
    TT_X(HeapValidate), TT_X(HeapSetInformation), TT_X(HeapCompact), TT_X(GetProcessHeaps), TT_X(HeapLock), TT_X(HeapUnlock), TT_X(HeapWalk),
    TT_X(RtlAllocateHeap), TT_X(RtlFreeHeap), TT_X(RtlReAllocateHeap), TT_X(RtlSizeHeap),
    TT_X(LocalAlloc), TT_X(LocalFree), TT_X(LocalReAlloc), TT_X(LocalSize), TT_X(LocalLock), TT_X(LocalUnlock), TT_X(LocalFlags), TT_X(LocalHandle),
    TT_X(GlobalAlloc), TT_X(GlobalFree), TT_X(GlobalReAlloc), TT_X(GlobalSize), TT_X(GlobalLock), TT_X(GlobalUnlock), TT_X(GlobalFlags), TT_X(GlobalHandle),
    TT_X(GlobalWire), TT_X(GlobalUnWire), TT_X(GlobalFix), TT_X(GlobalUnfix), TT_X(GlobalCompact), TT_X(LocalCompact), TT_X(LocalShrink),
    TT_X(GlobalMemoryStatusEx), TT_X(GlobalMemoryStatus),
    TT_X(QueryPerformanceCounter), TT_X(QueryPerformanceFrequency), TT_X(GetTickCount), TT_X(GetTickCount64), TT_X(timeGetTime),
    TT_X(GetSystemTimeAsFileTime), TT_X(GetSystemTimePreciseAsFileTime), TT_X(QueryInterruptTime), TT_X(QueryUnbiasedInterruptTime),
    TT_X(NtQuerySystemTime), TT_X(NtQueryPerformanceCounter), TT_X(GetSystemTime), TT_X(GetLocalTime),
    TT_X(FileTimeToSystemTime), TT_X(SystemTimeToFileTime), TT_X(FileTimeToLocalFileTime), TT_X(CompareFileTime),
    TT_X(GetTimeZoneInformation), TT_X(GetDynamicTimeZoneInformation), TT_X(GetTimeZoneInformationForYear),
    TT_X(GetDynamicTimeZoneInformationEffectiveYears),
    TT_X(GetSystemInfo), TT_X(GetNativeSystemInfo), TT_X(GetSystemTimeAdjustment), TT_X(IsProcessorFeaturePresent), TT_X(GetVersionExA), TT_X(GetVersionExW),
    TT_X(RtlGetVersion), TT_X(GetVersion), TT_X(VerifyVersionInfoW), TT_X(RtlVerifyVersionInfo), TT_X(VerSetConditionMask), TT_X(RtlGetNtVersionNumbers), TT_X(RtlGetDeviceFamilyInfoEnum),
    TT_X(GetComputerNameA), TT_X(GetComputerNameW), TT_X(GetComputerNameExW), TT_X(GetUserNameA), TT_X(GetUserNameW),
    TT_X(GetLogicalProcessorInformation), TT_X(GetLogicalProcessorInformationEx), TT_X(GetSystemTimes), TT_X(GetProcessTimes),
    TT_X(GetThreadTimes), TT_X(SetThreadExecutionState), TT_X(GetProcessIoCounters), TT_X(GetFirmwareType),
    TT_X(MultiByteToWideChar), TT_X(WideCharToMultiByte),


    TT_X(CompareStringOrdinal), TT_X(RtlUpcaseUnicodeChar), TT_X(RtlDowncaseUnicodeChar),
    TT_X(CharUpperW), TT_X(CharLowerW), TT_X(CharUpperA), TT_X(CharLowerA),
    TT_X(lstrlenA), TT_X(lstrlenW), TT_X(lstrcpyA), TT_X(lstrcpyW), TT_X(lstrcpynA), TT_X(lstrcpynW), TT_X(lstrcatA), TT_X(lstrcatW),
    TT_X(OutputDebugStringA), TT_X(OutputDebugStringW), TT_X(IsDebuggerPresent), TT_X(CheckRemoteDebuggerPresent), TT_X(DebugBreak),
    TT_X(GetConsoleMode), TT_X(SetConsoleMode),
    TT_X(GetConsoleWindow), TT_X(AllocConsole), TT_X(FreeConsole), TT_X(AttachConsole),
    TT_X(GetConsoleSelectionInfo),
    TT_X(EncodePointer), TT_X(DecodePointer), TT_X(EncodeSystemPointer), TT_X(DecodeSystemPointer), TT_X(RtlEncodePointer), TT_X(RtlDecodePointer),
    TT_X(RtlCaptureStackBackTrace), TT_X(RtlZeroMemory), TT_X(RtlFillMemory), TT_X(RtlMoveMemory), TT_X(RtlCopyMemory), TT_X(RtlCompareMemory),
    TT_X(RtlInitUnicodeString), TT_X(QueryThreadCycleTime), TT_X(QueryProcessCycleTime),
    TT_X(GetPhysicallyInstalledSystemMemory), TT_X(IsNativeVhdBoot), TT_X(SetProcessDEPPolicy),
    TT_X(SetProcessWorkingSetSize), TT_X(SetProcessPriorityBoost),
    TT_X(EventRegister), TT_X(EventUnregister),
    TT_X(EventWriteTransfer), TT_X(EventSetInformation), TT_X(EventEnabled), TT_X(EventProviderEnabled),
    TT_X(SystemFunction036), TT_X(ProcessPrng))

/* overridden by the Wayland driver when it is linked in */
__attribute__((weak)) void tt_wl_idle_inhibit(bool on) { (void)on; }

/* user32 exports these on Windows (they live here with the other NLS code) */
TT_EXPORTS("user32", k32_char_user32, TT_X(CharUpperW), TT_X(CharLowerW), TT_X(CharUpperA), TT_X(CharLowerA))
