/*
 * Sections and the newer virtual-memory calls (tests/ntdll.c):
 *
 *   sections   NtCreateSection(Ex)/NtOpenSection (object-namespace names, SEC_COMMIT/SEC_RESERVE,
 *              file-backed or pagefile-backed), NtMapViewOfSection(Ex), NtUnmapViewOfSection(Ex)
 *              (any address inside the view), NtAreMappedFilesTheSame; all on the kernel32
 *              file-mapping objects, in this process (other processes: STATUS_NOT_SUPPORTED)
 *   kernel32   MapViewOfFile3(FromApp), MapViewOfFileFromApp, MapViewOfFileExNuma,
 *              CreateFileMapping2/FromApp/NumaW, VirtualAlloc2(FromApp) with address
 *              requirements (range and alignment), VirtualLock/VirtualUnlock (mlock)
 *   ntdll      NtAllocateVirtualMemoryEx, NtLock/UnlockVirtualMemory, NtFlushVirtualMemory
 * SEC_IMAGE sections are kernel32's CreateFileMapping(SEC_IMAGE) image views (file_map.cpp): private copies laid
 * out and relocated as an image; the loader maps the modules it loads itself.
 */
#include "titania.h"
#include "frame_trace.h"
#include "util/handle_rights.h"
#include "util/named_object.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/fd_io.h"
#include "util/readlink_str.h"
#include "util/pe_view.h"
#include "util/oa_probe.h"
#include "util/sa_copy.h"
#include "util/sd_tail.h"
#include "util/try_alloc.h"
#include "util/wow64_out.h"
#include "util/guest_copy.h"
#include "util/plain_lock.h"
#include "util/keep_last_error.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/io_threads.h"
#include "util/counting_bloom.h"
#include "nls.h"
#include "nt_internal.h"
#include "module_lookup.h"
#include "builtin_image.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <algorithm>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>

extern bool tt_object_is_permanent(tt_object *o);
extern void tt_object_set_permanent(tt_object *o, bool on);
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
#include <unordered_set>
#include <vector>
#include <new>

extern void *tt_map_view_raw_from(int fd, uint64_t sec_size, DWORD sec_prot, void *rsec, tt_object *sec_obj,
                                  DWORD access, uint64_t off, SIZE_T n, void *addr, uintptr_t hi_limit, DWORD *err_out, const void *caller);

struct tt_awe_map_op {
    void *va;
    size_t size;
    int fd;
    uint64_t off;
    int prev_fd;
    uint64_t prev_off;
};
extern bool tt_vm_awe_validate_range(const void *addr, size_t size);   /* kernel32_vm.cpp */
extern int tt_vm_awe_remap_locked(const void *contig_base, size_t contig_size,
                                  const tt_awe_map_op *ops, size_t count, bool skip_invalid,
                                  uint64_t *gens_out = nullptr);   /* kernel32_vm.cpp */
extern int tt_procmap_query_path(uintptr_t addr, char *out, size_t out_sz, uint64_t *ino_out);   /* kernel32_vm.cpp */
extern WINAPI void *tt_virtual_commit_fast_ms(void *addr, SIZE_T size, DWORD prot, SIZE_T *out_size);   /* kernel32_vm.cpp */
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern bool tt_fd_path(int fd, std::string *out);
extern NTSTATUS tt_vm_target_nt(HANDLE process, DWORD need, pid_t *pid);   /* kernel32_vm.cpp */
extern HANDLE tt_create_section_mapping(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCWSTR name, DWORD access, bool file_map_mask);   /* file_map.cpp */
extern HANDLE tt_open_section_nt(DWORD access, bool inherit, LPCWSTR name);   /* file_map.cpp */
extern bool tt_unmap_view_local(const void *p, bool exact_base);              /* file_map.cpp */

NTSTATUS tt_nt_object_name(const void *oa, std::u16string &out, bool need_name);
NTSTATUS tt_nt_new_object_name(const void *oa, DWORD access, std::u16string &out);
bool tt_nt_known_dll_resolve(const void *oa_p, std::string &dll_out, bool &wow64_out, bool &inherit_out, NTSTATUS *status_out);
HANDLE tt_section_from_pe_fd(int fd, DWORD access, bool inherit);   /* file_map.cpp */
bool tt_builtin_image_file(const char *lname, std::vector<uint8_t> &out);        /* loader.cpp */
bool tt_builtin_image_file_wine(const char *lname, std::vector<uint8_t> &out);   /* loader.cpp */
bool tt_anticheat_eos_game(void);                                                /* anticheat.cpp */
uintptr_t tt_max_app_address(void);   /* kernel32.cpp */
uintptr_t tt_vm_place_top(void);
/* [a, a + n) reaches beyond the user space of a 64-bit process: STATUS_INVALID_PARAMETER before anything else is looked at. WoW64 has no such check */
static bool past_user64(uintptr_t a, size_t n) { return TT_64 && (a > tt_max_app_address() || n > tt_max_app_address() - a + 1); }
DWORD tt_file_section_size_error(uint64_t size);   /* file_map.cpp */
void *tt_virtual_alloc_placed(SIZE_T size, DWORD type, DWORD prot, uintptr_t lo, uintptr_t hi, size_t align);
bool tt_valid_alloc_prot(DWORD p);   /* kernel32_vm.cpp */
int tt_host_vma_range(uintptr_t a, uintptr_t *lo, uintptr_t *hi);   /* kernel32_vm.cpp */
void tt_memory_mark_no_change(void *alloc_base);   /* kernel32_vm.cpp */
DWORD tt_virtual_protect(void *addr, SIZE_T size, DWORD prot, DWORD *old);   /* kernel32_vm.cpp */
NTSTATUS tt_vm_map_placeholder_view(void *base, size_t size, int fd, uint64_t off, DWORD wp, void *rsec, bool file_backed);   /* kernel32_vm.cpp */
NTSTATUS tt_vm_unmap_view_preserve(const void *p);   /* kernel32_vm.cpp */
NTSTATUS tt_memory_unmap_refused(const void *p);   /* kernel32_vm.cpp */
void *tt_memory_file_view_section(int fd, uint64_t size, uint64_t file_size, bool commit_tail);   /* kernel32_vm.cpp */
void tt_memory_section_put(void *sec);   /* kernel32_vm.cpp */
uintptr_t tt_vm_find(size_t size, uintptr_t lo, uintptr_t hi, size_t align, bool top_down);
uint32_t tt_vm_away_seen(void);   /* kernel32_vm.cpp */
bool tt_vm_away_wait(uint32_t seen);   /* kernel32_vm.cpp */

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_OBJECT_NAME_EXISTS = 0x40000000, ST_DATATYPE_MISALIGNMENT = (NTSTATUS)0x80000002,
    ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    ST_INVALID_HANDLE = (NTSTATUS)0xC0000008, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017,
    ST_CONFLICTING_ADDRESSES = (NTSTATUS)0xC0000018, ST_NOT_MAPPED_VIEW = (NTSTATUS)0xC0000019, ST_INVALID_VIEW_SIZE = (NTSTATUS)0xC000001F,
    ST_INVALID_FILE_FOR_SECTION = (NTSTATUS)0xC0000020,
    ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024, ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS)0xC0000034,
    ST_OBJECT_NAME_COLLISION = (NTSTATUS)0xC0000035, ST_SECTION_TOO_BIG = (NTSTATUS)0xC0000040, ST_INVALID_PAGE_PROTECTION = (NTSTATUS)0xC0000045,
    ST_SECTION_PROTECTION = (NTSTATUS)0xC000004E, ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB,
    ST_INVALID_IMAGE_FORMAT = (NTSTATUS)0xC000007B, ST_INVALID_IMAGE_NOT_MZ = (NTSTATUS)0xC000012F, ST_IMAGE_NOT_AT_BASE = (NTSTATUS)0x40000003, ST_NOT_SAME_DEVICE = (NTSTATUS)0xC00000D4,
    ST_INVALID_PARAMETER_2 = (NTSTATUS)0xC00000F0, ST_INVALID_PARAMETER_3 = (NTSTATUS)0xC00000F1, ST_INVALID_PARAMETER_4 = (NTSTATUS)0xC00000F2, ST_INVALID_PARAMETER_5 = (NTSTATUS)0xC00000F3, ST_INVALID_PARAMETER_6 = (NTSTATUS)0xC00000F4, ST_INVALID_PARAMETER_8 = (NTSTATUS)0xC00000F6,
    ST_MAPPED_FILE_SIZE_ZERO = (NTSTATUS)0xC000011E, ST_INVALID_ADDRESS = (NTSTATUS)0xC0000141, ST_MAPPED_ALIGNMENT = (NTSTATUS)0xC0000220,
    ST_WORKING_SET_QUOTA = (NTSTATUS)0xC00000A1, ST_NOT_LOCKED = (NTSTATUS)0xC000002A,
    ST_SECTION_NOT_EXTENDED = (NTSTATUS)0xC0000087;
constexpr ULONG OBJ_INHERIT = 0x2, OBJ_OPENIF = 0x80;
constexpr ULONG SEC_NO_CHANGE = 0x400000, SEC_FILE = 0x800000, SEC_IMAGE = 0x1000000, SEC_RESERVE = 0x4000000, SEC_COMMIT = 0x8000000,
    MEM_DIFF_BASE_OK = 0x800000, MEM_DOS_LIM = 0x40000000, SEC_LARGE_PAGES = 0x80000000;
constexpr DWORD MEM_COMMIT_ = 0x1000, MEM_RESERVE_ = 0x2000, MEM_FREE_ = 0x10000, MEM_PRIVATE_ = 0x20000, MEM_MAPPED_ = 0x40000, MEM_IMAGE_ = 0x1000000;

constexpr DWORD ERROR_INVALID_ADDRESS = 487;
union LARGE_INTEGER { struct { DWORD LowPart; LONG HighPart; }; LONGLONG QuadPart; };
using OA = tt_oa_raw;
struct SA { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
struct MBI { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; TT_PAD64(pad0) SIZE_T RegionSize; DWORD State, Protect, Type; TT_PAD64(pad1) };
struct EXT_PARAM { uint64_t Type; union { uint64_t ULong64; void *Pointer; SIZE_T Size; HANDLE Handle; ULONG ULong; }; };
struct ADDR_REQ { void *LowestStartingAddress, *HighestEndingAddress; SIZE_T Alignment; };

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)
using tt::KeepLastError;

static inline __attribute__((always_inline)) bool peek_u8(const void *a, uint8_t *out)
{
    uint8_t v;
    __asm__ goto("1: movb (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=q"(v) : "r"(a) : "memory" : fault);
    *out = v;
    return true;
fault:
    return false;
}
bool is_pseudo_handle(HANDLE h, bool include_thread)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -4 || v == -5 || v == -6 || (include_thread && v == -2);
}
NTSTATUS process_status(HANDLE process)
{
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(process, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x0008 /* PROCESS_VM_OPERATION */)) return ST_ACCESS_DENIED;
    return !r || tt_process_is_self(r.get()) ? ST_SUCCESS : ST_NOT_SUPPORTED;
}
/* the process NtAllocateVirtualMemory(Ex) names, with PROCESS_VM_OPERATION: *pid 0 for ours (review 145 F4: another
 * process's was STATUS_NOT_SUPPORTED) */
NTSTATUS alloc_target(HANDLE process, pid_t *pid)
{
    return tt_vm_target_nt(process, 0x8 /* PROCESS_VM_OPERATION */, pid);
}
/* in that process (its handle broker), below hi when not 0; base and size come back rounded as ours do */
NTSTATUS alloc_remote(pid_t pid, void **base, SIZE_T *size, ULONG type, ULONG prot, uintptr_t hi)
{
    uintptr_t want = (uintptr_t)*base;
    uint64_t at = 0;
    if (NTSTATUS st = tt_vm_status(tt_hbroker_vm(pid, TT_VM_ALLOC, want, *size, type, prot, hi, &at, NULL), TT_VM_ALLOC)) return st;
    uintptr_t end = ((want ? want : (uintptr_t)at) + *size + 0xFFF) & ~(uintptr_t)0xFFF;
    *base = (void *)(uintptr_t)at;
    *size = end - (uintptr_t)at;
    return ST_SUCCESS;
}
bool valid_section_prot(ULONG p) { return p == 2 || p == 4 || p == 8 || p == 0x10 || p == 0x20 || p == 0x40 || p == 0x80; }
SIZE_T page_up(uint64_t n) { return (SIZE_T)((n + 0xFFF) & ~(uint64_t)0xFFF); }
SIZE_T query(const void *p, MBI *m) { DWORD err = 0; return tt_virtual_query(p, m, sizeof *m, &err); }
NTSTATUS from_error(DWORD e)
{
    switch (e) {
    case ERROR_ACCESS_DENIED: return ST_ACCESS_DENIED;
    case ERROR_INVALID_HANDLE: return ST_INVALID_HANDLE;
    case ERROR_INVALID_PARAMETER: return ST_INVALID_PARAMETER;
    case ERROR_INVALID_ADDRESS: case ERROR_ALREADY_EXISTS: case 17 /* EEXIST through errno */: return ST_CONFLICTING_ADDRESSES;
    case ERROR_FILE_NOT_FOUND: return ST_OBJECT_NAME_NOT_FOUND;
    case 1450 /* ERROR_NO_SYSTEM_RESOURCES */: return (NTSTATUS)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
    case 112 /* ERROR_DISK_FULL */: return (NTSTATUS)0xC000007F;   /* a section growing its file (bug: STATUS_NO_MEMORY) */
    default: return tt_sa_status(e, ST_NO_MEMORY);
    }
}

/* a file grown to size through a section: 0, or the status whatever the disk's free space (file_map.cpp) */
NTSTATUS growth_status(uint64_t size)
{
    DWORD e = ::tt_file_section_size_error(size);
    return e == ERROR_NOT_ENOUGH_MEMORY ? ST_SECTION_TOO_BIG : e ? ST_INVALID_PARAMETER : ST_SUCCESS;
}

/* A free range of size bytes, aligned, inside [lo, hi]; 0 if none. From the kernel's list of mappings, the
 * one place that knows about every mapping (host libraries, stacks, malloc); read with plain read() and parsed
 * by hand, lowest gap first. That costs a few dozen microseconds per call (it grows with the number of
 * mappings), so placed allocations first try where the last one with the same limits ended (gap_hint): a
 * program that allocates all its memory with a limit (LuaJIT: zero_bits = 1) pays one mmap per allocation,
 * like an unplaced one, and reads the list only when that address is taken. */
uintptr_t find_gap_once(uintptr_t lo, uintptr_t hi, SIZE_T size, SIZE_T align, bool top_down)
{
    auto up = [&](uintptr_t v) { return (v + align - 1) & ~(uintptr_t)(align - 1); };
    uintptr_t cur = up(lo < 0x10000 ? 0x10000 : lo), found = 0;
    bool done = false;
    auto fits = [&](uintptr_t gap_end) {
        if (!(cur >= lo && cur + size >= cur && cur + size <= gap_end && cur + size - 1 <= hi)) return false;
        if (!top_down) return true;
        /* MEM_TOP_DOWN: the highest place in the highest gap; keep looking */
        uintptr_t end = gap_end - 1 > hi ? hi + 1 : gap_end;
        found = (end - size) & ~(uintptr_t)(align - 1);
        return false;
    };
    /* the mappings from cur up, one PROCMAP_QUERY each (kernel32_vm.cpp): the walk stops at the first gap that fits,
     * without reading the mappings above it. Bug: every call read and parsed all of /proc/self/maps, milliseconds
     * with a fragmented heap's ten thousand mappings (32-bit placed allocations, views near an image) */
    for (int r;;) {
        uintptr_t a, b;
        if ((r = tt_host_vma_range(cur, &a, &b)) < 0) break;   /* no PROCMAP_QUERY: the parse below, from the start */
        if (!r) { if (fits(~(uintptr_t)0)) found = cur; return found; }   /* above the last mapping */
        if (fits(a)) return cur;
        uintptr_t next = up(b);
        if (next > hi || next < b) return found;
        cur = next;
    }
    cur = up(lo < 0x10000 ? 0x10000 : lo); found = 0;
    int fd;
    do { fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return 0;
    constexpr size_t kBufSz = 8192;
    std::unique_ptr<char[]> buf(new (std::nothrow) char[kBufSz]);
    if (!buf) { close(fd); return 0; }
    size_t have = 0; ssize_t r;
    while (!done) {
        do { r = read(fd, buf.get() + have, kBufSz - have); } while (r < 0 && errno == EINTR);
        if (r <= 0) break;
        have += (size_t)r;
        char *l = buf.get(), *end = buf.get() + have, *nl;
        while ((nl = (char *)memchr(l, '\n', (size_t)(end - l)))) {   /* "start-end perms ..." */
            uintptr_t a = 0, b = 0; const char *c = l;
            auto hex = [&](uintptr_t *v) { for (;; c++) { unsigned d = *c >= '0' && *c <= '9' ? *c - '0' : *c >= 'a' && *c <= 'f' ? *c - 'a' + 10 : 16; if (d > 15) break; *v = *v << 4 | d; } };
            hex(&a); if (*c == '-') { c++; hex(&b); }
            l = nl + 1;
            if (b <= cur) continue;
            if (fits(a)) { found = cur; done = true; break; }
            cur = up(b);
            if (cur > hi || cur < b) { done = true; break; }
        }
        have = (size_t)(end - l);
        memmove(buf.get(), l, have);
        if (have == kBufSz) break;   /* a line longer than the buffer: not a maps file */
    }
    close(fd);
    if (!done && fits(~(uintptr_t)0)) found = cur;   /* above the last mapping */
    return found;
}
uintptr_t find_gap(uintptr_t lo, uintptr_t hi, SIZE_T size, SIZE_T align, bool top_down = false)
{
    for (int round = 1;; round++) {   /* (freed pages take address space for a moment) */
        const uint32_t seen = tt_vm_away_seen();
        uintptr_t at = 0;
        /* the highest place: from the top down in growing windows (bug: always through all mappings from lo on) */
        if (top_down) for (uint64_t w = 64u << 20; !at && w < hi - lo; w <<= 3) at = find_gap_once(hi - (uintptr_t)w + 1, hi, size, align, true);
        if (!at) at = find_gap_once(lo, hi, size, align, top_down);
        if (at || round == 8 || !tt_vm_away_wait(seen)) return at;
    }
}
/* where the last placed allocation ended, and its limits: three words, read and written without a lock (a
 * mixed set is only a wrong guess: the address is checked against the caller's limits and mapped without
 * replacing anything) */
uintptr_t hint_lo, hint_hi, hint_next;
uintptr_t gap_hint(uintptr_t lo, uintptr_t hi, SIZE_T size, SIZE_T align)
{
    if (__atomic_load_n(&hint_lo, __ATOMIC_RELAXED) != lo || __atomic_load_n(&hint_hi, __ATOMIC_RELAXED) != hi) return 0;
    uintptr_t at = __atomic_load_n(&hint_next, __ATOMIC_RELAXED);
    at = (at + align - 1) & ~(uintptr_t)(align - 1);
    return at && at >= lo && at + size > at && at + size - 1 <= hi ? at : 0;
}
void gap_used(uintptr_t lo, uintptr_t hi, uintptr_t end)
{
    __atomic_store_n(&hint_lo, lo, __ATOMIC_RELAXED); __atomic_store_n(&hint_hi, hi, __ATOMIC_RELAXED);
    __atomic_store_n(&hint_next, (end + 0xFFFF) & ~(uintptr_t)0xFFFF, __ATOMIC_RELAXED);
}
/* the MEM_EXTENDED_PARAMETERs NtAllocateVirtualMemoryEx/VirtualAlloc2/MapViewOfFile3 know; each type
 * at most once, MemExtendedParameterInvalidType (0) and unknown types are invalid */
NTSTATUS ext_params(const EXT_PARAM *p, ULONG n, ADDR_REQ *req, USHORT *machine = nullptr)
{
    memset(req, 0, sizeof *req);
    if (machine) *machine = 0;
    if (!n) return ST_SUCCESS;
    if (!p) return ST_INVALID_PARAMETER;
    if ((uintptr_t)p & 7) return ST_DATATYPE_MISALIGNMENT;
    if ((size_t)n > SIZE_MAX / sizeof(EXT_PARAM)) return ST_ACCESS_VIOLATION;
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_read_range(p, (size_t)n * sizeof(EXT_PARAM), &pst)) return pst;
    unsigned seen = 0;
    for (ULONG i = 0; i < n; i++) {
        EXT_PARAM ep;
        if (!tt_peek_copy(&ep, p + i, sizeof ep)) return ST_ACCESS_VIOLATION;
        if (ep.Type & ~0xFFULL) return ST_INVALID_PARAMETER;
        unsigned type = (unsigned)(ep.Type & 0xFF);
        if (type < 32) { if (seen >> type & 1) return ST_INVALID_PARAMETER; seen |= 1u << type; }
        switch (type) {
        case 1: {   /* MemExtendedParameterAddressRequirements: 64 KiB units, the end of a page, inside user space */
            const ADDR_REQ *rp = (const ADDR_REQ *)ep.Pointer;
            if (!rp) return ST_INVALID_PARAMETER;
            ADDR_REQ r;
            if (!tt_probe_read_val(rp, &r, &pst)) return pst;
            uintptr_t lo = (uintptr_t)r.LowestStartingAddress, hi = (uintptr_t)r.HighestEndingAddress, limit = tt_max_app_address();
            if (r.Alignment & (r.Alignment - 1) || (r.Alignment && r.Alignment < 0x10000)) return ST_INVALID_PARAMETER;
            if (lo & 0xFFFF || lo >= limit) return ST_INVALID_PARAMETER;
            if (hi && ((hi & 0xFFF) != 0xFFF || hi > limit || hi <= lo)) return ST_INVALID_PARAMETER;
            *req = r;
            break;
        }
        case 2:     /* MemExtendedParameterNumaNode: one node here */
            if (ep.ULong != 0 && ep.ULong != 0xFFFFFFFF) return ST_INVALID_PARAMETER;
            break;
        case 5:     /* MemExtendedParameterAttributeFlags (MEM_EXTENDED_PARAMETER_NONPAGED*): none supported */
            if (ep.ULong64) return ST_NOT_SUPPORTED;
            break;
        case 6:     /* MemExtendedParameterImageMachine: for SEC_IMAGE views of multi-architecture images */
            if (machine) {
                if (ep.ULong > 0xFFFF) return ST_NOT_SUPPORTED;   /* no such COFF machine; never truncate to another one */
                *machine = (USHORT)ep.ULong;
            }
            break;
        default: return ST_INVALID_PARAMETER;
        }
    }
    return ST_SUCCESS;
}
/* The zero_bits argument of NtAllocateVirtualMemory/NtMapViewOfSection as the highest address it allows (0: no
 * limit). 1..21 count leading zero bits below bit 32: the allocation ends below 2^(32 - n), so 1 means the
 * low 2 GiB (LuaJIT allocates all its memory this way on x64). A value of 32 and more is a mask: the address
 * may use the bits up to the mask's highest set bit (x64 and WOW64). 22..31, and masks below the allocation
 * granularity, are invalid. false: invalid. (Wine ntdll/tests/virtual.c, values from Windows.) */
bool zero_bits_limit(ULONG_PTR zb, uintptr_t *hi)
{
    *hi = 0;
    if (!zb) return true;
    if (zb < 32) { if (zb > 21) return false; *hi = (uintptr_t)(0xFFFFFFFFu >> zb); return true; }
    if (zb > 32 && zb < 0xFFFF) return false;
    int msb = 63 - __builtin_clzll((unsigned long long)zb);
    *hi = msb + 1 >= (int)(8 * sizeof(uintptr_t)) ? ~(uintptr_t)0 : (((uintptr_t)1 << (msb + 1)) - 1);
    return true;
}
/* NtAllocateVirtualMemory with address requirements */
NTSTATUS alloc_ex(void **base, SIZE_T *size, ULONG type, ULONG prot, const ADDR_REQ &req)
{
    /* the pages the range touches: from the start of base's page (a new reservation: of its 64 KiB unit,
     * except MEM_REPLACE_PLACEHOLDER which replaces a 4 KiB-aligned split placeholder) */
    uintptr_t want = (uintptr_t)*base, start = want & ~(uintptr_t)(((type & MEM_RESERVE_) && !(type & 0x4000 /* MEM_REPLACE_PLACEHOLDER */)) ? 0xFFFF : 0xFFF);
    /* beyond user space: Win11 x64 returns STATUS_INVALID_PARAMETER; Win11 WoW64 returns STATUS_CONFLICTING_ADDRESSES */
    if (want > tt_max_app_address()) return TT_64 || !*size ? ST_INVALID_PARAMETER : ST_CONFLICTING_ADDRESSES;
    /* the first 64 KiB are never user memory: always taken, as Win11 26100 reports it (VirtualAlloc checks first: 87).
     * Bug: start rounded to 0 there and was placed anywhere. */
    if (want && want < 0x10000) return ST_CONFLICTING_ADDRESSES;
    if (want && *size > tt_max_app_address() - want + 1) return TT_64 ? ST_INVALID_PARAMETER : ST_CONFLICTING_ADDRESSES;
    if (want + *size < want) return ST_INVALID_PARAMETER;
    SIZE_T n = page_up(want - start + *size);
    if (!*size || !n) return ST_INVALID_PARAMETER;
    if (!want && n == tt_max_app_address() + 1) return tt_vm_place_top() < tt_max_app_address() ? ST_INVALID_PARAMETER : ST_CONFLICTING_ADDRESSES;   /* (tt_virtual_alloc) */
    if (type == 0x80000 /* MEM_RESET: only the whole pages inside the range (Windows rounds it inward) */) {
        start = (want + 0xFFF) & ~(uintptr_t)0xFFF;
        uintptr_t end = (want + *size) & ~(uintptr_t)0xFFF;
        if (end <= start) return ST_CONFLICTING_ADDRESSES;
        n = end - start;
    }
    /* a new allocation (no base: MEM_COMMIT alone reserves too) is placed by the requirements */
    bool constrained = req.Alignment || req.LowestStartingAddress || req.HighestEndingAddress;
    if (*base && constrained) return ST_INVALID_PARAMETER;
    /* MEM_RESET/MEM_RESET_UNDO work on existing memory: without an address there is none. Bug: with zero_bits or
     * requirements this reserved new memory (MEM_RESERVE was or'ed in); without them VirtualAlloc mapped some. */
    if (!want && !(type & (MEM_COMMIT_ | MEM_RESERVE_))) return ST_CONFLICTING_ADDRESSES;
    void *r = NULL;
    DWORD va_err = 0;
    if (constrained) {
        uintptr_t lo = (uintptr_t)req.LowestStartingAddress;
        uintptr_t hi = req.HighestEndingAddress ? (uintptr_t)req.HighestEndingAddress : tt_vm_place_top();
        SIZE_T align = req.Alignment ? req.Alignment : 0x10000;
        if (lo > hi || (lo && align > 0x10000 && (lo & (align - 1)))) return ST_INVALID_PARAMETER;
        /* from the runtime's own bookkeeping where it places the program's memory (64-bit), else searched */
        void *placed = tt_virtual_alloc_placed(n, type | MEM_RESERVE_, prot, lo, hi, align);
        if (placed != (void *)-1) {
            if (!placed) return errno == EINVAL ? ST_INVALID_PARAMETER : errno == ENOTSUP ? ST_NOT_SUPPORTED :
                                errno == EPERM ? (NTSTATUS)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */ : ST_NO_MEMORY;
            r = placed;
        }
        for (int tries = 0; tries < 9 && !r; tries++) {   /* another thread may take the gap first */
            bool top_down = type & 0x100000;   /* MEM_TOP_DOWN (bug: ignored here, always the lowest gap) */
            uintptr_t at = tries || top_down ? 0 : gap_hint(lo, hi, n, align);
            if (!at) at = find_gap(lo, hi, n, align, top_down);
            if (!at) return ST_NO_MEMORY;
            r = tt_virtual_alloc_call((void *)at, n, type | MEM_RESERVE_, prot, &va_err);
            if (r == (void *)at && !top_down) gap_used(lo, hi, at + n);
            if (r && r != (void *)at) {   /* never outside the requirements */
                tt_virtual_free(r, 0, 0x8000 /* MEM_RELEASE */); r = NULL;
            } else if (!r && va_err != ERROR_INVALID_ADDRESS) break;   /* not a lost race */
        }
    } else r = tt_virtual_alloc_call(want ? (void *)start : NULL, n, type, prot, &va_err);
    /* a given address that cannot be had: taken (also when only its 64 KiB unit is), or not reserved for a commit.
     * Bug: every failure at an address read as that conflict, a commit the system has no memory for too. */
    if (!r) {
        if (va_err == ERROR_INVALID_ADDRESS) return want || n == tt_vm_place_top() + 1 ? ST_CONFLICTING_ADDRESSES : ST_NO_MEMORY;
        if (va_err == 50 /* ERROR_NOT_SUPPORTED */) return ST_NOT_SUPPORTED;
        if (va_err == ERROR_ACCESS_DENIED) return ST_ACCESS_DENIED;
        if (va_err == ERROR_INVALID_PARAMETER) return type == MEM_COMMIT_ && start == 0x7FFE0000u && n == 0x1000 ? ST_INVALID_PAGE_PROTECTION : ST_INVALID_PARAMETER;   /* (KUSER_SHARED_DATA) */
        if (va_err == 1314 /* ERROR_PRIVILEGE_NOT_HELD: MEM_LARGE_PAGES */) return (NTSTATUS)0xC0000061;   /* (bug: STATUS_NO_MEMORY) */
        if (va_err == 170 /* ERROR_BUSY: MEM_RESET_UNDO lost data */) return (NTSTATUS)0x80000011;   /* STATUS_DEVICE_BUSY */
        return ST_NO_MEMORY;
    }
    *base = r; *size = n;
    return ST_SUCCESS;
}

/* validate view protection and compute required SECTION_MAP_* handle access (checked before section protection) */
NTSTATUS view_prot_need(ULONG prot, DWORD *need_out)
{
    if (prot & ~0x7FFu) return ST_INVALID_PAGE_PROTECTION;
    if ((prot & 0x600u) == 0x600u /* PAGE_NOCACHE | PAGE_WRITECOMBINE */) return ST_INVALID_PAGE_PROTECTION;
    DWORD bp = prot & 0xFFu;
    if (bp == 1 && (prot & ~0xFFu)) return ST_INVALID_PAGE_PROTECTION;   /* PAGE_NOACCESS + modifiers invalid */
    switch (bp) {
    case 1: case 2: case 8: *need_out = 0x4; break;           /* SECTION_MAP_READ */
    case 4: *need_out = 0x2; break;                            /* SECTION_MAP_WRITE */
    case 0x10: case 0x20: case 0x80: *need_out = 0x8; break;   /* SECTION_MAP_EXECUTE */
    case 0x40: *need_out = 0x2 | 0x8; break;                   /* SECTION_MAP_WRITE | SECTION_MAP_EXECUTE */
    default: return ST_INVALID_PAGE_PROTECTION;
    }
    return ST_SUCCESS;
}
/* a view's FILE_MAP_* access for a page protection, if the section allows it */
NTSTATUS view_access(ULONG prot, ULONG sec, DWORD *access)
{
    bool exec_sec = sec == 0x10 || sec == 0x20 || sec == 0x40 || sec == 0x80, write_sec = sec == 4 || sec == 0x40;
    switch (prot & 0xFFu) {
    case 1: *access = 0; break;
    case 2: *access = 4; break;
    case 4: if (!write_sec) return ST_SECTION_PROTECTION; *access = 2; break;
    case 8: *access = 1; break;
    case 0x10: case 0x20: if (!exec_sec) return ST_SECTION_PROTECTION; *access = 0x24; break;
    case 0x40: if (!exec_sec || !write_sec) return ST_SECTION_PROTECTION; *access = 0x22; break;
    case 0x80: if (!exec_sec) return ST_SECTION_PROTECTION; *access = 0x21; break;
    default: return ST_INVALID_PAGE_PROTECTION;
    }
    return ST_SUCCESS;
}
struct known_sec_meta { dev_t dev; ino_t ino; std::u16string win_path; };
struct image_view_meta { void *base; size_t size; std::u16string win_path; dev_t dev; ino_t ino; bool has_file; };
pthread_rwlock_t image_view_meta_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<tt_object *, known_sec_meta> *known_secs_map;
std::map<uintptr_t, image_view_meta> *image_views_meta;
tt::CountingBloom<4096> known_secs_bloom;
tt::CountingBloom<4096> image_views_meta_bloom;

std::u16string known_dll_win_path(const std::string &dll, bool wow64)
{
    std::string s = std::string((TT_64 && !wow64) ? "C:\\windows\\system32\\" : "C:\\windows\\SysWOW64\\") + dll;
    return std::u16string(s.begin(), s.end());
}
bool win_path_stat(const std::u16string &wp, dev_t *dev, ino_t *ino)
{
    if (wp.empty()) return false;
    char *u8 = tt_w2u((const WCHAR *)wp.c_str(), (int)wp.size());
    if (!u8) return false;
    char *up = tt_win_to_unix(u8);
    free(u8);
    if (!up) return false;
    struct stat st;
    bool ok = stat(up, &st) == 0;
    free(up);
    if (ok) { *dev = st.st_dev; *ino = st.st_ino; }
    return ok;
}
bool eq_u16_ci(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}
void forget_known_sec(tt_object *obj)
{
    if (!obj || !known_secs_bloom.may_match((uintptr_t)obj)) return;
    tt::SysvScopedWrLock lk(image_view_meta_lock);
    if (known_secs_map && known_secs_map->erase(obj))
        known_secs_bloom.remove_locked((uintptr_t)obj);
}
void remember_known_sec(tt_object *obj, const std::string &dll, bool wow64)
{
    if (!obj || obj->u.mapping.fd < 0) return;
    struct stat st;
    if (fstat(obj->u.mapping.fd, &st) != 0) return;
    std::u16string wp = known_dll_win_path(dll, wow64);
    tt::SysvScopedWrLock lk(image_view_meta_lock);
    if (!known_secs_map) known_secs_map = new (std::nothrow) std::unordered_map<tt_object *, known_sec_meta>();
    if (!known_secs_map) return;
    auto it = known_secs_map->find(obj);
    if (it != known_secs_map->end()) {
        it->second = { st.st_dev, st.st_ino, std::move(wp) };
        return;
    }
    if (!tt::try_hash_insert_probe(*known_secs_map))
        return;
    if (known_secs_map->emplace(obj, known_sec_meta{ st.st_dev, st.st_ino, std::move(wp) }).second)
        known_secs_bloom.add_locked((uintptr_t)obj);
}
void record_image_view_meta_impl(tt_object *sec_obj, int fd, void *base, size_t size)
{
    if (!base || !size || fd < 0) return;
    struct stat fst;
    bool fst_ok = fstat(fd, &fst) == 0;
    std::u16string wp;
    bool from_known = false;
    if (sec_obj && fst_ok && known_secs_bloom.may_match((uintptr_t)sec_obj)) {
        tt::SysvScopedRdLock lk(image_view_meta_lock);
        if (known_secs_map) {
            auto it = known_secs_map->find(sec_obj);
            if (it != known_secs_map->end() && it->second.dev == fst.st_dev && it->second.ino == fst.st_ino) {
                wp = it->second.win_path;
                from_known = true;
            }
        }
    }
    dev_t dev = 0; ino_t ino = 0; bool has_file = false;
    if (from_known) {
        has_file = win_path_stat(wp, &dev, &ino);
    } else {
        std::string upath;
        if (tt_fd_path(fd, &upath) && strncmp(upath.c_str(), "/memfd:", 7) != 0 &&
            strncmp(upath.c_str(), "/dev/", 5) != 0) {
            char *w = tt_unix_to_win(upath.c_str());
            if (w) {
                WCHAR *ws = tt_u2w(w, -1);
                if (ws) { wp.assign((const char16_t *)ws); free(ws); }
                free(w);
            }
            if (fst_ok) { dev = fst.st_dev; ino = fst.st_ino; has_file = true; }
        }
    }
    if (wp.empty() && !has_file) return;
    uintptr_t lo = (uintptr_t)base, hi = lo + size;
    tt::SysvScopedWrLock lk(image_view_meta_lock);
    if (!image_views_meta) image_views_meta = new (std::nothrow) std::map<uintptr_t, image_view_meta>();
    if (!image_views_meta) return;
    /* Erase any existing entries overlapping [lo, hi) in O(log N + overlaps); entries stay disjoint. */
    auto it = image_views_meta->lower_bound(lo);
    if (it != image_views_meta->begin()) {
        auto prev = std::prev(it);
        if (prev->first + prev->second.size > lo) {
            image_views_meta_bloom.remove_locked(prev->first);
            image_views_meta->erase(prev);
        }
    }
    while (it != image_views_meta->end() && it->first < hi) {
        image_views_meta_bloom.remove_locked(it->first);
        it = image_views_meta->erase(it);
    }
    if (!tt::try_alloc_probe(sizeof(std::pair<const uintptr_t, image_view_meta>) + 64u)) return;
    if (image_views_meta->emplace(lo, image_view_meta{ base, size, std::move(wp), dev, ino, has_file }).second)
        image_views_meta_bloom.add_locked(lo);
}
void record_image_view_meta(tt_object *sec_obj, void *base, size_t size)
{
    if (!sec_obj) return;
    record_image_view_meta_impl(sec_obj, sec_obj->u.mapping.fd, base, size);
}
void forget_image_view_meta(const void *base)
{
    if (!base || !image_views_meta_bloom.may_match((uintptr_t)base)) return;
    tt::SysvScopedWrLock lk(image_view_meta_lock);
    if (image_views_meta && image_views_meta->erase((uintptr_t)base))
        image_views_meta_bloom.remove_locked((uintptr_t)base);
}

NTSTATUS map_view(HANDLE sec, HANDLE process, void **base, uint64_t offset, SIZE_T *size, ULONG alloc_type, ULONG prot, uintptr_t hi_limit = 0, SIZE_T commit = 0, const void *caller = nullptr)
{
    if (!base || !size) return ST_ACCESS_VIOLATION;
    if (is_pseudo_handle(sec, true)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD granted; tt::Ref o = tt_ref_rights(sec, 0, &granted);
    if (!o) return ST_INVALID_HANDLE;
    if (o->type != TT_OBJ_MAPPING) return ST_OBJECT_TYPE_MISMATCH;
    pid_t pid = 0;
    if (NTSTATUS st = alloc_target(process, &pid)) return st;
    if (*base && hi_limit && (uintptr_t)*base > hi_limit) return ST_INVALID_PARAMETER;
    if (past_user64((uintptr_t)*base, *size)) return ST_INVALID_PARAMETER;
    /* Windows x64/WoW64 rejects AT_ROUND_TO_PAGE (MEM_DOS_LIM) before alignment; accepts SEC_NO_CHANGE,
     * MEM_DIFFERENT_IMAGE_BASE_OK, SEC_LARGE_PAGES, and low 6-bit NUMA preferred node. */
    if (alloc_type & ~(0x3Fu | 0x2000u /* MEM_RESERVE */ | 0x100000u /* MEM_TOP_DOWN */ | SEC_NO_CHANGE | MEM_DIFF_BASE_OK |
                       0x20000000u /* MEM_LARGE_PAGES */ | SEC_LARGE_PAGES | 0x4000u /* MEM_REPLACE_PLACEHOLDER */))
        return ST_INVALID_PARAMETER;
    const uint64_t align_mask = (alloc_type & 0x4000u /* MEM_REPLACE_PLACEHOLDER */) ? 0xFFFu : 0xFFFFu;
    if ((offset & align_mask) || ((uintptr_t)*base & align_mask)) return ST_MAPPED_ALIGNMENT;
    /* MEM_RESERVE on a file's data section: the view may reach past the section, those pages reserved until
     * VirtualAlloc(MEM_COMMIT) extends the file over them (only a writable section can grow:
     * STATUS_SECTION_PROTECTION). This process only: another one's view goes through the broker. */
    const bool file_rsv = (alloc_type & 0x6000u) == 0x2000u /* MEM_RESERVE, no MEM_REPLACE_PLACEHOLDER */ && !pid && !o->u.mapping.rsec &&
                          (o->u.mapping.prot & (SEC_FILE | SEC_IMAGE)) == SEC_FILE;
    if ((alloc_type & 0x2000u /* MEM_RESERVE */) && !o->u.mapping.rsec && !file_rsv) return ST_INVALID_PARAMETER;
    if (file_rsv && (o->u.mapping.prot & 0xFF) != 0x04 && (o->u.mapping.prot & 0xFF) != 0x40) return ST_SECTION_PROTECTION;
    if (*size && commit > *size) return ST_INVALID_PARAMETER;
    /* MEM_REPLACE_PLACEHOLDER: a data view over exactly one placeholder at base, here (tt_vm_map_placeholder_view) */
    const bool replace_ph = (alloc_type & 0x4000) != 0;
    if (replace_ph && !*base) return ST_INVALID_PARAMETER;
    if (replace_ph && (pid || (o->u.mapping.prot & SEC_IMAGE))) return ST_NOT_SUPPORTED;
    uint64_t total = __atomic_load_n(&o->u.mapping.size, __ATOMIC_ACQUIRE);
    uint64_t limit = ((o->u.mapping.prot & (SEC_FILE | SEC_IMAGE)) == SEC_FILE) ? total : ((total + 0xFFF) & ~(uint64_t)0xFFF);
    if (offset >= total || (*size && ((offset + *size > limit && !file_rsv) || offset + *size < offset))) return ST_INVALID_VIEW_SIZE;
    DWORD access = 0x4 /* FILE_MAP_READ */;
    DWORD need = 0x4 /* SECTION_MAP_READ */;
    /* an image view gets each section's own protection whatever the caller asks (the loader maps PAGE_EXECUTE
     * image sections with PAGE_READWRITE views): no check of the view's protection against the section's */
    if (NTSTATUS st = view_prot_need(prot, &need)) return st;
    if (granted && (granted & need) != need) return ST_ACCESS_DENIED;
    if (!(o->u.mapping.prot & SEC_IMAGE)) {
        if (NTSTATUS st = view_access(prot, o->u.mapping.prot & 0xFF, &access)) return st;
    } else {
        DWORD bp = prot & 0xFFu;
        if (bp == 0x10 || bp == 0x20 || bp == 0x40 || bp == 0x80)
            access = 0x20 /* FILE_MAP_EXECUTE */;
    }
    if (!*size && total - offset > (uint64_t)(SIZE_MAX - 0xFFFF)) return ST_NO_MEMORY;
    if (*size > SIZE_MAX - 0xFFF) return ST_NO_MEMORY;
    SIZE_T n = *size ? *size : (SIZE_T)(total - offset);
    if ((uintptr_t)*base > tt_max_app_address()) return ST_INVALID_PARAMETER;   /* beyond user space */
    /* a 64-bit program that is not large-address-aware gets no data view above its limit, though VirtualAlloc gives memory there (sweep111
     * q1440.vm.nolaa.NtMapViewOfSection.*). caller: NtMapViewOfSection, the Ex function was not recorded */
    if (TT_64 && caller && !pid && (uintptr_t)*base > tt_vm_place_top() && !(o->u.mapping.prot & SEC_IMAGE)) return ST_INVALID_PARAMETER;
    if (*base && n > tt_max_app_address() - (uintptr_t)*base + 1)
        return TT_64 && *size ? ST_INVALID_PARAMETER : ST_CONFLICTING_ADDRESSES;   /* (tt_map_view_raw_from) */
    if (pid) {
        uint64_t rbase = (uint64_t)(uintptr_t)*base;
        uint64_t rsize = (uint64_t)*size;
        uint64_t rhi = hi_limit ? (uint64_t)hi_limit : (TT_64 ? 0ULL : (uint64_t)tt_max_app_address());
        DWORD rsec_prot = o->u.mapping.prot;
        if (o->u.mapping.rsec) {
            /* NH-04: mark SEC_RESERVE shared (same as spawn.cpp DuplicateHandle) so local & remote views stay coherent. */
            tt_memory_section_shared(o->u.mapping.rsec);
            rsec_prot &= ~0x4000000u /* SEC_RESERVE */;
        }
        NTSTATUS st = tt_hbroker_vm_map_view(pid, o->u.mapping.fd, total, rsec_prot, offset,
                                             &rbase, &rsize, (uint64_t)commit, rhi,
                                             alloc_type, prot, access);
        if (st == ST_SUCCESS || st == ST_IMAGE_NOT_AT_BASE) {
            *base = (void *)(uintptr_t)rbase;
            *size = (SIZE_T)rsize;
        }
        return st;
    }
    auto commit_rsec = [&](void *vp, SIZE_T vsz, bool preserve_ph) -> NTSTATUS {
        if (!commit || !o->u.mapping.rsec) return ST_SUCCESS;
        DWORD cerr = 0;
        if (!tt_virtual_alloc(vp, commit < vsz ? commit : vsz, 0x1000 /* MEM_COMMIT */, prot, &cerr)) {
            if (preserve_ph) tt_vm_unmap_view_preserve(vp);
            else tt_unmap_view_local(vp, true);
            return from_error(cerr);
        }
        return ST_SUCCESS;
    };
    if (replace_ph) {
        DWORD wp = (prot & 0xFFu) == 0x10 ? ((prot & ~0xFFu) | 0x20u) : prot;   /* the view's protection, as tt_map_view_raw derives it from access */
        if (NTSTATUS st = tt_vm_map_placeholder_view(*base, n, o->u.mapping.fd, offset, wp, o->u.mapping.rsec, (o->u.mapping.prot & SEC_FILE) != 0)) return st;
        SIZE_T mapped_sz = page_up(n);
        if (NTSTATUS cst = commit_rsec(*base, mapped_sz, true)) return cst;
        if ((alloc_type & SEC_NO_CHANGE) || (o->u.mapping.prot & SEC_NO_CHANGE)) tt_memory_mark_no_change(*base);
        *size = mapped_sz;
        return ST_SUCCESS;
    }
    DWORD err = 0;
    void *rsec = o->u.mapping.rsec;
    uint64_t vis = total;   /* the section as the view sees it */
    if (file_rsv) {
        struct stat st;
        if (fstat(o->u.mapping.fd, &st)) return from_error(tt_errno_to_win(errno));
        vis = std::max<uint64_t>(total, offset + n);
        if (!(rsec = tt_memory_file_view_section(o->u.mapping.fd, vis, std::min<uint64_t>(total, (uint64_t)st.st_size),
                                                 (o->u.mapping.prot & SEC_COMMIT) != 0))) return ST_NO_MEMORY;
    }
    uintptr_t local_hi = *base ? 0 : (hi_limit ? hi_limit : (TT_64 ? (uintptr_t)0 : tt_max_app_address()));
    void *p = ::tt_map_view_raw_from(o->u.mapping.fd, vis, o->u.mapping.prot & ~SEC_NO_CHANGE, rsec, o.get(), access, offset, n, *base, local_hi, &err, caller);
    if (file_rsv) tt_memory_section_put(rsec);   /* the view holds its own reference */
    if (!p) return err == 193 /* ERROR_BAD_EXE_FORMAT */ ? ST_INVALID_IMAGE_FORMAT : from_error(err);
    SIZE_T mapped_sz = page_up(n);
    if (NTSTATUS cst = commit_rsec(p, mapped_sz, false)) return cst;
    if ((prot & 0x100u /* PAGE_GUARD */) && !rsec && !(o->u.mapping.prot & SEC_IMAGE)) {
        DWORD old_p = 0;
        tt_virtual_protect(p, mapped_sz, prot, &old_p);
    }
    if ((alloc_type & SEC_NO_CHANGE) || (o->u.mapping.prot & SEC_NO_CHANGE)) tt_memory_mark_no_change(p);
    *base = p; *size = mapped_sz;
    if (o->u.mapping.prot & SEC_IMAGE) {   /* an image view away from its preferred base (or offset > 0): STATUS_IMAGE_NOT_AT_BASE */
        if (offset > 0) return ST_IMAGE_NOT_AT_BASE;
        const uint8_t *b = (const uint8_t *)p;
        uint32_t pe = 0;
        if (mapped_sz >= 0x40 && tt_peek_u32(b + 0x3C, &pe) && pe <= mapped_sz - 56) {
            uint16_t magic = 0;
            if (tt_peek_u16(b + pe + 24, &magic)) {
                uint64_t ib = 0;
                bool got_ib = false;
                if (magic == 0x20B) { int64_t v = 0; got_ib = tt_peek_i64(b + pe + 24 + 24, &v); ib = (uint64_t)v; }
                else { uint32_t v = 0; got_ib = tt_peek_u32(b + pe + 24 + 28, &v); ib = v; }
                if (got_ib && ib != (uint64_t)(uintptr_t)p) return ST_IMAGE_NOT_AT_BASE;
            }
        }
    }
    return ST_SUCCESS;
}
NTSTATUS unmap_view(HANDLE process, void *addr)
{
    pid_t pid = 0;
    if (NTSTATUS st = alloc_target(process, &pid)) return st;
    if (pid) return tt_hbroker_vm_unmap_view(pid, (uintptr_t)addr);
    return tt_unmap_view_local(addr, false) ? ST_SUCCESS : tt_memory_unmap_refused(addr);
}
/* the file a mapped address shows in /proc/self/maps, as stat() identifies it (false: not file-backed, or
 * the path no longer names that inode). stat() on both sides: btrfs reports the superblock's device in
 * maps but the subvolume's in stat */
bool mapped_file_of(const void *addr, dev_t *dev, ino_t *ino)
{
    constexpr size_t kPbufSz = 4096;
    std::unique_ptr<char[]> pbuf(new (std::nothrow) char[kPbufSz]);
    if (!pbuf) return false;
    pbuf[0] = 0;
    uint64_t qino = 0;
    int pr = tt_procmap_query_path((uintptr_t)addr, pbuf.get(), kPbufSz, &qino);
    if (pr >= 0) {
        if (pr == 0 || !qino || pbuf[0] != '/') return false;
        struct stat st;
        if (!stat(pbuf.get(), &st) && (uint64_t)st.st_ino == qino) { *dev = st.st_dev; *ino = st.st_ino; return true; }
        return false;
    }
    pbuf.reset();
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    std::string line;
    bool ok = false;
    while (tt_getline_str(f, line)) {
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
        unsigned long a, b, off, ma, mi; char perms[8]; unsigned long long in; int path_at = 0;
        if (sscanf(line.c_str(), "%lx-%lx %7s %lx %lx:%lx %llu %n", &a, &b, perms, &off, &ma, &mi, &in, &path_at) < 7) continue;
        if ((uintptr_t)addr < a || (uintptr_t)addr >= b) continue;
        const char *path = (path_at > 0 && (size_t)path_at <= line.size()) ? line.c_str() + path_at : NULL;
        struct stat st;
        if (in && path && *path == '/' && !stat(path, &st) && (unsigned long long)st.st_ino == in) { *dev = st.st_dev; *ino = st.st_ino; ok = true; }
        break;
    }
    fclose(f);
    return ok;
}
struct mod_snap { bool found = false; void *base = nullptr; std::string unix_path; std::u16string win_path; };
struct image_id { dev_t dev = 0; ino_t ino = 0; bool has_file = false; std::u16string win_path; };
bool resolve_image_id(const void *addr, const MBI &mbi, const mod_snap &ms, image_id *id)
{
    if (ms.found) {
        id->win_path = ms.win_path;
        if (!ms.unix_path.empty()) {
            struct stat st;
            if (!stat(ms.unix_path.c_str(), &st)) { id->dev = st.st_dev; id->ino = st.st_ino; id->has_file = true; }
        } else if (!ms.win_path.empty()) {
            id->has_file = win_path_stat(ms.win_path, &id->dev, &id->ino);
        }
        return id->has_file || !id->win_path.empty();
    }
    bool found = false;
    if (image_views_meta_bloom.may_match((uintptr_t)mbi.AllocationBase)) {
        tt::SysvScopedRdLock lk(image_view_meta_lock);
        if (image_views_meta) {
            auto it = image_views_meta->find((uintptr_t)mbi.AllocationBase);
            if (it != image_views_meta->end()) {
                const auto &e = it->second;
                if ((uintptr_t)addr >= (uintptr_t)e.base && (uintptr_t)addr < (uintptr_t)e.base + e.size) {
                    id->win_path = e.win_path;
                    id->dev = e.dev; id->ino = e.ino; id->has_file = e.has_file;
                    found = true;
                }
            }
        }
    }
    if (found && !id->has_file && !id->win_path.empty())
        id->has_file = win_path_stat(id->win_path, &id->dev, &id->ino);
    return found && (id->has_file || !id->win_path.empty());
}

} // namespace

/* ================================================================== sections */

static NTSTATUS section_object_name(const OA *oa, DWORD access, std::u16string &out, bool need_name)
{
    if (oa && oa->RootDirectory && is_pseudo_handle(oa->RootDirectory, true))
        return ST_OBJECT_TYPE_MISMATCH;
    if (need_name) return tt_nt_object_name(oa, out, true);
    if (NTSTATUS st = tt_nt_new_object_name(oa, access, out)) return st;
    if (oa && (oa->Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    return ST_SUCCESS;
}
static WINAPI NTSTATUS create_section(HANDLE *out, DWORD access, const OA *oa, const LARGE_INTEGER *max, ULONG prot, ULONG attrs,
                               HANDLE file, const EXT_PARAM *params, ULONG count, const char *trace_fn, const void *ra)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    int64_t max_val = 0;
    if (max && !tt_probe_read_i64(&max->QuadPart, &max_val, &pst)) return tt_wow64_out(pst, out, oa);
    tt_probed_oa poa;
    /* Win11 26100 (ntdll:om:604): invalid page protection is rejected before ObjectName length limits,
     * while invalid OA/ObjectName pointers still fault with STATUS_ACCESS_VIOLATION. */
    if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, true)) {
        if ((st == (NTSTATUS)0xC0000033 || st == (NTSTATUS)0x80000002) && !valid_section_prot(prot)) st = ST_INVALID_PAGE_PROTECTION;
        return tt_wow64_out(st, out, oa);
    }
    const OA *safe_oa = poa.present ? &poa.local_oa : NULL;
    auto finish = [&](NTSTATUS st) {
        tt_wow64_out(st, out, oa);
        if (__builtin_expect(tt_debug, 0)) {
            tt_trace_obj_nt(trace_fn, safe_oa, access, out, st, true, ra);
            if (st < 0 && !strcmp(trace_fn, "NtCreateSection") && (!safe_oa || !safe_oa->ObjectName)) {
                extern bool tt_trace_budget(unsigned *n, const char *what);
                static unsigned sec_fail_n[64];
                if (tt_trace_budget(&sec_fail_n[(unsigned)st % 64u], "NtCreateSection failures"))
                    TT_TRACE("NtCreateSection(access %#x, max %#llx, prot %#x, attrs %#x, file %p) = %#x\n",
                             (unsigned)access, max ? (unsigned long long)max_val : 0ull, (unsigned)prot, (unsigned)attrs, file, (unsigned)st);
            }
        }
        return st;
    };
    ADDR_REQ req;
    if (NTSTATUS st = ext_params(params, count, &req)) return finish(st);
    if (!(attrs & (SEC_COMMIT | SEC_RESERVE | SEC_IMAGE | SEC_FILE)) ||
        ((attrs & SEC_COMMIT) && (attrs & SEC_RESERVE)) ||
        ((attrs & SEC_IMAGE) && (attrs & (SEC_COMMIT | SEC_RESERVE))))
        return finish(ST_INVALID_PARAMETER_6);
    if (!valid_section_prot(prot)) return finish(ST_INVALID_PAGE_PROTECTION);
    extern __thread bool tt_nt_create_no_openif;
    struct NoOpenIfGuard {
        bool prev;
        explicit NoOpenIfGuard(const OA *o) : prev(tt_nt_create_no_openif) { tt_nt_create_no_openif = !(o && (o->Attributes & OBJ_OPENIF)); }
        ~NoOpenIfGuard() { tt_nt_create_no_openif = prev; }
    };
    if (attrs & SEC_IMAGE) {   /* an image section of a PE file: kernel32's CreateFileMapping(SEC_IMAGE) (file_map.cpp) */
        if (!file) return finish(ST_INVALID_FILE_FOR_SECTION);
        if (is_pseudo_handle(file, true)) return finish(ST_OBJECT_TYPE_MISMATCH);
        DWORD facc; tt::Ref f = tt_ref_rights(file, 0, &facc);
        if (!f) return finish(ST_INVALID_HANDLE);
        if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return finish(ST_OBJECT_TYPE_MISMATCH);
        if (!facc) facc = f->u.file.access;
        bool no_exec = (attrs & 0x10000000u /* SEC_IMAGE_NO_EXECUTE */) != 0;
        DWORD want_facc = 0x01u /* FILE_READ_DATA */;
        if (!no_exec && prot >= 0x10u) want_facc |= 0x20u /* FILE_EXECUTE */;
        if (prot == 0x04u || prot == 0x40u) want_facc |= 0x02u /* FILE_WRITE_DATA */;
        if (facc && (facc & want_facc) != want_facc) return finish(ST_ACCESS_DENIED);
        struct stat ist;
        if (fstat(f->u.file.fd, &ist) == 0 && ist.st_size == 0) return finish(ST_INVALID_FILE_FOR_SECTION);
        if (max && max_val < 0) return finish(ST_SECTION_TOO_BIG);
        std::u16string in;
        if (NTSTATUS st = section_object_name(safe_oa, access, in, false)) return finish(st);
        KeepLastError keep;
        SA isa = { sizeof isa, safe_oa ? safe_oa->SecurityDescriptor : NULL, safe_oa && (safe_oa->Attributes & OBJ_INHERIT) };
        /* the loader's PAGE_EXECUTE is fine here; CreateFileMapping does not take it */
        ULONG kprot = prot == 0x10 ? 0x20 : prot;   /* (valid_section_prot refuses PAGE_NOACCESS) */
        ULONG sec_flags = SEC_IMAGE | (attrs & (0x10000000u /* SEC_IMAGE_NO_EXECUTE bit */ | SEC_NO_CHANGE));
        uint64_t img_req = (max && max_val > 0) ? (uint64_t)max_val : 0;
        HANDLE h;
        {
            NoOpenIfGuard ng(safe_oa);
            h = tt_create_section_mapping(file, &isa, kprot | sec_flags, (DWORD)(img_req >> 32), (DWORD)img_req, in.empty() ? NULL : (const WCHAR *)in.c_str(), access, false);
        }
        if (!h) {
            DWORD e = tt_get_last_error();
            if (e == ERROR_ALREADY_EXISTS) return finish(ST_OBJECT_NAME_COLLISION);
            if (!in.empty() && e == ERROR_INVALID_HANDLE) return finish(ST_OBJECT_TYPE_MISMATCH);
            if (e == ERROR_NOT_ENOUGH_MEMORY && img_req > 0) {
                std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[4096]());
                ssize_t nr = hdr ? tt_pread_some(f->u.file.fd, hdr.get(), 4096, 0) : -1;
                tt_pe_view pev{};
                if (nr >= 0x40 && tt_pe_parse(hdr.get(), (size_t)nr, &pev, false) && pev.size_of_image) {
                    uint64_t img_aligned = ((uint64_t)pev.size_of_image + 0xFFF) & ~(uint64_t)0xFFF;
                    if (img_req > img_aligned) return finish(ST_SECTION_TOO_BIG);
                }
            }
            if (e != 193 /* ERROR_BAD_EXE_FORMAT */) return finish(from_error(e));
            uint8_t dos[0x40] = {};
            ssize_t got_r = tt_pread_some(f->u.file.fd, dos, sizeof dos, 0);
            size_t got = got_r > 0 ? (size_t)got_r : 0;
            if (got < 2 || dos[0] != 'M' || dos[1] != 'Z') return finish(ST_INVALID_IMAGE_NOT_MZ);
            if (got < sizeof dos) return finish((NTSTATUS)0xC0000130 /* STATUS_INVALID_IMAGE_PROTECT */);
            uint32_t lfanew = 0;
            memcpy(&lfanew, dos + 0x3C, 4);
            uint8_t sig[0x40] = {};
            size_t sgot = 0;
            if (lfanew <= (uint32_t)INT32_MAX) {
                ssize_t sr = tt_pread_some(f->u.file.fd, sig, sizeof sig, lfanew);
                if (sr > 0) sgot = (size_t)sr;
            }
            if (sgot >= 2 && sig[0] == 'N' && sig[1] == 'E') {
                uint8_t exetyp = sgot > 0x36 ? sig[0x36] : 0;
                if (exetyp == 2) return finish((NTSTATUS)0xC0000131 /* STATUS_INVALID_IMAGE_WIN_16 */);
                if (exetyp == 5) return finish((NTSTATUS)0xC0000130 /* STATUS_INVALID_IMAGE_PROTECT */);
                return finish((NTSTATUS)0xC000011B /* STATUS_INVALID_IMAGE_NE_FORMAT */);
            }
            if (sgot < 4 || memcmp(sig, "PE\0\0", 4) != 0)
                return finish((NTSTATUS)0xC0000130 /* STATUS_INVALID_IMAGE_PROTECT */);
            return finish(ST_INVALID_IMAGE_FORMAT);
        }
        tt::Ref mo = tt::handle(h, TT_OBJ_MAPPING);
        bool existed = tt_get_last_error() == ERROR_ALREADY_EXISTS;
        if (existed && !(safe_oa && (safe_oa->Attributes & OBJ_OPENIF))) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_OBJECT_NAME_COLLISION); }
        if (existed && !access) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_ACCESS_DENIED); }
        if (!existed && mo) forget_known_sec(mo.get());
        if (!tt_poke_copy(out, &h, sizeof h)) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_ACCESS_VIOLATION); }
        return finish(existed ? ST_OBJECT_NAME_EXISTS : ST_SUCCESS);
    }
    /* PAGE_EXECUTE: the loader's image sections only (bug, review 240 L1: kernel32 refused it, STATUS_INVALID_PARAMETER) */
    if (prot == 0x10) return finish(ST_INVALID_PAGE_PROTECTION);
    uint64_t size = max ? (uint64_t)max_val : 0;
    if (max && max_val < 0) return finish(ST_SECTION_TOO_BIG);
    if (file) {
        if (is_pseudo_handle(file, true)) return finish(ST_OBJECT_TYPE_MISMATCH);
        tt::Ref f = tt::handle(file, 0);
        if (!f) return finish(ST_INVALID_HANDLE);
        if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return finish(ST_OBJECT_TYPE_MISMATCH);
        struct stat st;
        if (fstat(f->u.file.fd, &st)) return finish(ST_INVALID_HANDLE);
        if (!size && !st.st_size) return finish(ST_MAPPED_FILE_SIZE_ZERO);
        bool writable = prot == 4 || prot == 0x40;
        if (size > (uint64_t)st.st_size)   /* only a writable section grows its file */
            if (NTSTATUS big = writable ? growth_status(size) : ST_SECTION_TOO_BIG) return finish(big);
    } else if (!size) return finish(ST_INVALID_PARAMETER_4);
    std::u16string n;
    if (NTSTATUS st = section_object_name(safe_oa, access, n, false)) return finish(st);
    KeepLastError keep;
    SA sa = { sizeof sa, safe_oa ? safe_oa->SecurityDescriptor : NULL, safe_oa && (safe_oa->Attributes & OBJ_INHERIT) };
    HANDLE h;
    {
        NoOpenIfGuard ng(safe_oa);
        h = tt_create_section_mapping(file ? file : INVALID_HANDLE_VALUE, &sa, prot | (attrs & (SEC_COMMIT | SEC_RESERVE | SEC_NO_CHANGE | 0x10000000u | 0x40000000u)),
                                      (DWORD)(size >> 32), (DWORD)size, n.empty() ? NULL : (const WCHAR *)n.c_str(), access, false);
    }
    /* the name belongs to another type (kernel32's ERROR_INVALID_HANDLE; the file handle was checked above), as
     * ntdll_obj.cpp's created() maps it (review 244 L3: STATUS_INVALID_HANDLE) */
    if (!h) {
        DWORD e = tt_get_last_error();
        if (e == ERROR_ALREADY_EXISTS) return finish(ST_OBJECT_NAME_COLLISION);
        if (!n.empty() && e == ERROR_INVALID_HANDLE) return finish(ST_OBJECT_TYPE_MISMATCH);
        return finish(from_error(e));
    }
    tt::Ref mo = tt::handle(h, TT_OBJ_MAPPING);
    bool existed = tt_get_last_error() == ERROR_ALREADY_EXISTS;
    if (existed && !(safe_oa && (safe_oa->Attributes & OBJ_OPENIF))) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_OBJECT_NAME_COLLISION); }
    if (existed && !access) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_ACCESS_DENIED); }
    if (!tt_poke_copy(out, &h, sizeof h)) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_ACCESS_VIOLATION); }
    return finish(existed ? ST_OBJECT_NAME_EXISTS : ST_SUCCESS);
}
static WINAPI NTSTATUS tt_NtCreateSectionEx(HANDLE *out, DWORD access, const OA *oa, const LARGE_INTEGER *max, ULONG prot, ULONG attrs,
                                            HANDLE file, const EXT_PARAM *params, ULONG count)
{
    return create_section(out, access, oa, max, prot, attrs, file, params, count, "NtCreateSectionEx", __builtin_return_address(0));
}
static WINAPI NTSTATUS tt_NtCreateSection(HANDLE *out, DWORD access, const OA *oa, const LARGE_INTEGER *max, ULONG prot, ULONG attrs, HANDLE file)
{
    return create_section(out, access, oa, max, prot, attrs, file, NULL, 0, "NtCreateSection", __builtin_return_address(0));
}
static WINAPI NTSTATUS tt_NtExtendSection(HANDLE sec, LARGE_INTEGER *new_size)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    int64_t req_sz = 0;
    if (!tt_probe_read_i64(new_size ? &new_size->QuadPart : NULL, &req_sz, &pst)) return pst;
    if (!tt_probe_write_range(new_size, sizeof(LARGE_INTEGER), &pst)) return pst;
    if (is_pseudo_handle(sec, true)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref o = tt_ref_rights(sec, 0, &acc);
    if (!o) return ST_INVALID_HANDLE;
    if (o->type != TT_OBJ_MAPPING) return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x0010u /* SECTION_EXTEND_SIZE */)) return ST_ACCESS_DENIED;
    if ((o->u.mapping.prot & SEC_IMAGE) || !(o->u.mapping.prot & SEC_FILE)) return ST_SECTION_NOT_EXTENDED;
    DWORD sp = o->u.mapping.prot & 0xFFu;
    if ((sp != 0x04u && sp != 0x40u) || o->u.mapping.fd < 0) return ST_SECTION_NOT_EXTENDED;
    tt_obj_lock(o.get());   /* (a negative size is a huge one: STATUS_SECTION_TOO_BIG, Win11 26100) */
    uint64_t cur = __atomic_load_n(&o->u.mapping.size, __ATOMIC_ACQUIRE);
    if ((uint64_t)req_sz <= cur) {
        tt_obj_unlock(o.get());
        LONGLONG out_sz = (LONGLONG)cur;
        return tt_poke_copy(new_size, &out_sz, sizeof out_sz) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    if (sizeof(off_t) == 4 && (uint64_t)req_sz > 0x7FFFFFFFull) {
        tt_obj_unlock(o.get());
        return ST_NO_MEMORY;
    }
    struct stat st;
    if (fstat(o->u.mapping.fd, &st) != 0) {
        tt_obj_unlock(o.get());
        return ST_SECTION_NOT_EXTENDED;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size < (uint64_t)req_sz) {
        if (NTSTATUS big = growth_status((uint64_t)req_sz)) { tt_obj_unlock(o.get()); return big; }
        /* the new tail's space allocated at extend time, as Windows does (tt_file_grow) */
        if (int e = tt_file_grow(o->u.mapping.fd, st.st_size < 0 ? 0 : (uint64_t)st.st_size, (uint64_t)req_sz)) {
            tt_obj_unlock(o.get());
            return tt_errno_to_win(e) == 112 /* ERROR_DISK_FULL */ ? (NTSTATUS)0xC000007F /* STATUS_DISK_FULL */ : e == ENOMEM ? ST_NO_MEMORY : ST_SECTION_NOT_EXTENDED;
        }
    }
    if (o->u.mapping.rsec && !tt_memory_section_extend(o->u.mapping.rsec, (uint64_t)req_sz)) {
        tt_obj_unlock(o.get());
        return ST_NO_MEMORY;
    }
    __atomic_store_n(&o->u.mapping.size, (uint64_t)req_sz, __ATOMIC_RELEASE);
    tt_obj_unlock(o.get());
    LONGLONG out_sz = (LONGLONG)req_sz;
    return tt_poke_copy(new_size, &out_sz, sizeof out_sz) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}
static int open_ci_in_dir(const char *dir, const char *name)
{
    constexpr size_t kPathSz = 4096;
    std::unique_ptr<char[]> path(new (std::nothrow) char[kPathSz]);
    if (!path) return -1;
    if ((size_t)snprintf(path.get(), kPathSz, "%s/%s", dir, name) < kPathSz) {
        int fd = tt_open_regular_ro(path.get());
        if (fd >= 0) return fd;
    }
    DIR *d = opendir(dir);
    if (!d) return -1;
    int fd = -1;
    while (struct dirent *de = readdir(d)) {
        if (tt_name_eq(de->d_name, strlen(de->d_name), name, strlen(name))) {
            if ((size_t)snprintf(path.get(), kPathSz, "%s/%s", dir, de->d_name) < kPathSz)
                fd = tt_open_regular_ro(path.get());
            break;
        }
    }
    closedir(d);
    return fd;
}
static void minimal_pe32_image(std::vector<uint8_t> &out)
{
    out.assign(0x1000, 0);
    uint8_t *b = out.data();
    auto w16 = [&](size_t o, uint16_t v) { memcpy(b + o, &v, 2); };
    auto w32 = [&](size_t o, uint32_t v) { memcpy(b + o, &v, 4); };
    const size_t nt = TT_BUILTIN_NT_OFF, oh = nt + 24;   /* the DOS part of every image Titania makes (Topic 578) */
    tt_builtin_dos_header(b);
    memcpy(b + nt, "PE\0\0", 4);
    w16(nt + 4, 0x014C); w32(nt + 8, TT_BUILTIN_TIMESTAMP);
    w16(nt + 20, 224); w16(nt + 22, 0x2102);
    w16(oh + 0, 0x010B); b[oh + 2] = 14; b[oh + 3] = 20;
    w32(oh + 28, 0x10000000); w32(oh + 32, 0x1000);
    w32(oh + 36, TT_BUILTIN_FILE_ALIGN); w16(oh + 40, 10); w16(oh + 44, 10); w16(oh + 48, 10);
    w32(oh + 56, 0x1000); w32(oh + 60, TT_BUILTIN_HEADERS_SIZE);
    w16(oh + 68, 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */); w16(oh + 70, 0x0140 /* DYNAMIC_BASE | NX_COMPAT */);
    w32(oh + 72, 0x100000); w32(oh + 76, 0x1000); w32(oh + 80, 0x100000); w32(oh + 84, 0x1000);
    w32(oh + 92, 16);
    w32(oh + 64, tt_pe_checksum(b, out.size()));
}
static NTSTATUS open_known_dll_section(HANDLE *out, DWORD access, bool inherit, const std::string &dll, bool wow64)
{
    /* KnownDlls sections are read/execute only on Windows; reject ACCESS_SYSTEM_SECURITY, reserved bits,
     * and any explicit disallowed rights even when combined with MAXIMUM_ALLOWED. */
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    if (access & 0x0CE00000u) return ST_ACCESS_DENIED;
    const DWORD allowed = 0x2000Du;   /* READ_CONTROL | SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE */
    if ((access & 0x001FFFFFu) & ~0x001F001Fu) return ST_ACCESS_DENIED;
    DWORD explicit_req = tt_section_access(access & ~0x02000000u);
    if (!explicit_req && !(access & (0x02000000u | 0x01000000u))) return ST_ACCESS_DENIED;
    if (explicit_req & ~allowed) return ST_ACCESS_DENIED;
    DWORD granted = ((access & 0x02000000u) ? allowed : explicit_req) | (access & 0x01000000u) | 0x00800000u /* TT_ACCESS_TRACKED */;

    std::string lname = dll;
    if (lname.size() > 4 && !strcasecmp(lname.c_str() + lname.size() - 4, ".dll")) lname.resize(lname.size() - 4);
    /* For base builtins (and any currently loaded builtin module) matching the process architecture, always
     * synthesize via tt_builtin_image_file() so \KnownDlls\ntdll.dll matches in-memory .text byte-for-byte
     * even in Wine/Proton prefixes or stale system32 directories. */
    bool is_builtin = !strcasecmp(lname.c_str(), "ntdll") || !strcasecmp(lname.c_str(), "kernel32") ||
                      !strcasecmp(lname.c_str(), "kernelbase") || !strcasecmp(lname.c_str(), "win32u") ||
                      !strcasecmp(lname.c_str(), "user32");
    if (!is_builtin)
        is_builtin = tt::with_module_by_name(lname.c_str(), [](tt_module *m) { return m && m->builtin; });
    bool synth_builtin = (!wow64 || !TT_64) && is_builtin;

    HANDLE h = NULL;
    if (!synth_builtin && tt_prefix && *tt_prefix) {
        constexpr size_t kSysSz = 4096;
        std::unique_ptr<char[]> sys(new (std::nothrow) char[kSysSz]);
        const char *rel = (TT_64 && !wow64) ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64";
        if (sys && *tt_prefix_path(sys.get(), kSysSz, tt_prefix, rel)) {
            int fd = open_ci_in_dir(sys.get(), dll.c_str());
            if (fd >= 0) h = tt_section_from_pe_fd(fd, granted, inherit);
        }
    }
    if (!h) {
        std::vector<uint8_t> img;
        bool is_core = !strcasecmp(lname.c_str(), "ntdll") || !strcasecmp(lname.c_str(), "kernel32") ||
                       !strcasecmp(lname.c_str(), "kernelbase");
        if (!wow64 || !TT_64) {
            if (is_core && tt_anticheat_eos_game()) tt_builtin_image_file_wine(lname.c_str(), img);
            else tt_builtin_image_file(lname.c_str(), img);
        } else {
            minimal_pe32_image(img);
        }
        int fd = memfd_create(dll.c_str(), MFD_CLOEXEC);   /* the name tells map_image_view the module */
        if (fd < 0) return ST_NO_MEMORY;
        size_t off = 0;
        while (off < img.size()) {
            ssize_t w = write(fd, img.data() + off, img.size() - off);
            if (w <= 0) { if (w < 0 && errno == EINTR) continue; close(fd); return ST_NO_MEMORY; }
            off += (size_t)w;
        }
        h = tt_section_from_pe_fd(fd, granted, inherit);
        if (!h) return ST_NO_MEMORY;
    }
    tt::Ref mo = tt::handle(h, TT_OBJ_MAPPING);
    if (mo) remember_known_sec(mo.get(), dll, wow64);
    if (!tt_poke_copy(out, &h, sizeof h)) { if (mo) tt_handle_close_if(h, mo.get()); return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}
static NTSTATUS open_section(HANDLE *out, DWORD access, const OA *oa, const void *ra)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (TT_64) { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }   /* Win11 26100 NtOpenSection zeroes *out on entry; WoW64: tt_wow64_out */
    tt_probed_oa poa;
    if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, false)) return st;
    const OA *safe_oa = poa.present ? &poa.local_oa : NULL;
    auto finish = [&](NTSTATUS st) {
        if (__builtin_expect(tt_debug, 0)) tt_trace_obj_nt("NtOpenSection", safe_oa, access, out, st, false, ra);
        return st;
    };
    std::string kdll; bool kwow64 = false, kinherit = false; NTSTATUS kst = ST_SUCCESS;
    if (tt_nt_known_dll_resolve(safe_oa, kdll, kwow64, kinherit, &kst)) {
        if (kst) return finish(kst);
        return finish(open_known_dll_section(out, access, kinherit, kdll, kwow64));
    }
    std::u16string n;
    if (NTSTATUS st = section_object_name(safe_oa, access, n, true)) return finish(st);
    KeepLastError keep;
    HANDLE h = tt_open_section_nt(access, safe_oa && (safe_oa->Attributes & OBJ_INHERIT) != 0, (const WCHAR *)n.c_str());
    if (!h && tt_get_last_error() == ERROR_INVALID_HANDLE) return finish(ST_OBJECT_TYPE_MISMATCH);   /* another type's name (review 244 L3) */
    if (!h) return finish(from_error(tt_get_last_error()));
    tt::Ref mo = tt::handle(h, TT_OBJ_MAPPING);
    if (!access) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_ACCESS_DENIED); }
    if (!tt_poke_copy(out, &h, sizeof h)) { if (mo) tt_handle_close_if(h, mo.get()); return finish(ST_ACCESS_VIOLATION); }
    return finish(ST_SUCCESS);
}
static WINAPI NTSTATUS tt_NtOpenSection(HANDLE *out, DWORD access, const OA *oa)
{
    return tt_wow64_out(open_section(out, access, oa, __builtin_return_address(0)), out, oa);
}
static WINAPI __attribute__((noinline, cold)) void trace_map_view_fail_ms(HANDLE sec, void *want, int64_t off_val, SIZE_T wsz, ULONG alloc_type, ULONG prot, NTSTATUS st)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned map_fail_n[64];
    if (tt_trace_budget(&map_fail_n[(unsigned)st % 64u], "NtMapViewOfSection failures"))
        TT_TRACE("NtMapViewOfSection(sec %p, base %p, off %#llx, size %#zx, alloc %#x, prot %#x) = %#x\n",
                 sec, want, (unsigned long long)off_val, (size_t)wsz, (unsigned)alloc_type, (unsigned)prot, (unsigned)st);
}
static WINAPI __attribute__((noinline)) NTSTATUS nt_map_view_of_section_ms(HANDLE sec, HANDLE process, void **base, ULONG_PTR zero_bits, SIZE_T commit,
                                                                                   const LARGE_INTEGER *offset, SIZE_T *size, int inherit, ULONG alloc_type, ULONG prot, const void *ra)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(base, sizeof *base, &pst)) return pst;
    if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    int64_t off_val = 0;
    if (offset && !tt_probe_read_i64(&offset->QuadPart, &off_val, &pst)) return pst;
    void *local_base = NULL;
    SIZE_T local_size = 0;
    if (!tt_peek_copy(&local_base, base, sizeof local_base) || !tt_peek_copy(&local_size, size, sizeof local_size))
        return ST_ACCESS_VIOLATION;
    void *want = local_base;
    SIZE_T wsz = local_size;
    uintptr_t hi = 0;
    NTSTATUS st = (inherit != 1 && inherit != 2) ? ST_INVALID_PARAMETER :
                  !zero_bits_limit(zero_bits, &hi) ? ST_INVALID_PARAMETER :
                  map_view(sec, process, &local_base, (uint64_t)off_val, &local_size, alloc_type, prot, hi, commit, ra);
    if (st == ST_SUCCESS || st == ST_IMAGE_NOT_AT_BASE) {
        if (!tt_poke_copy(base, &local_base, sizeof local_base) || !tt_poke_copy(size, &local_size, sizeof local_size)) {
            (alloc_type & 0x4000u /* MEM_REPLACE_PLACEHOLDER */) ? (void)tt_vm_unmap_view_preserve(local_base) : (void)unmap_view(process, local_base);
            st = ST_ACCESS_VIOLATION;
        }
    }
    if (__builtin_expect(tt_debug, 0) && st < 0)
        trace_map_view_fail_ms(sec, want, off_val, wsz, alloc_type, prot, st);
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_NtMapViewOfSection(HANDLE sec, HANDLE process, void **base, ULONG_PTR zero_bits, SIZE_T commit,
                                                     const LARGE_INTEGER *offset, SIZE_T *size, int inherit, ULONG alloc_type, ULONG prot)
{
    return nt_map_view_of_section_ms(sec, process, base, zero_bits, commit, offset, size, inherit, alloc_type, prot, __builtin_return_address(0));
}
/* the COFF machine of a SEC_IMAGE section's file (0: not an image section, or unreadable) */
static USHORT section_image_machine(HANDLE sec)
{
    tt::Ref o = tt::handle(sec, TT_OBJ_MAPPING);
    if (!o || !(o->u.mapping.prot & SEC_IMAGE) || o->u.mapping.fd < 0) return 0;
    uint32_t pe = 0;
    USHORT m = 0;
    if (!tt_pread_all(o->u.mapping.fd, &pe, 4, 0x3C) || !tt_pread_all(o->u.mapping.fd, &m, 2, (uint64_t)pe + 4)) return 0;
    return m;
}
static WINAPI NTSTATUS nt_map_view_of_section_ex_impl(HANDLE sec, HANDLE process, void **base, const LARGE_INTEGER *offset, SIZE_T *size,
                                               ULONG alloc_type, ULONG prot, const EXT_PARAM *params, ULONG count, bool probe_args)
{
    int64_t off_val = 0;
    if (probe_args) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(base, sizeof *base, &pst)) return pst;
        if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
        if (offset && !tt_probe_read_i64(&offset->QuadPart, &off_val, &pst)) return pst;
    } else {
        if (offset) off_val = offset->QuadPart;
    }
    void *local_base = NULL;
    SIZE_T local_size = 0;
    if (!tt_peek_copy(&local_base, base, sizeof local_base) || !tt_peek_copy(&local_size, size, sizeof local_size))
        return ST_ACCESS_VIOLATION;
    void *want = local_base;
    SIZE_T wsz = local_size;
    USHORT machine = 0, img_machine = 0;
    auto trace = [&](NTSTATUS st) {
        /* an i386 image mapped into a 64-bit process: mapped, with STATUS_IMAGE_MACHINE_TYPE_MISMATCH (Windows 11) */
        extern int tt_process_is_32bit(HANDLE h);
        if (img_machine == 0x14c && (st == ST_SUCCESS || st == ST_IMAGE_NOT_AT_BASE) && tt_process_is_32bit(process) == 0)
            st = (NTSTATUS)0x4000000E;
        if (__builtin_expect(tt_debug, 0) && st < 0) {
            extern bool tt_trace_budget(unsigned *n, const char *what);
            static unsigned mapex_fail_n[64];
            if (tt_trace_budget(&mapex_fail_n[(unsigned)st % 64u], "NtMapViewOfSectionEx failures"))
                TT_TRACE("NtMapViewOfSectionEx(sec %p, base %p, off %#llx, size %#zx, alloc %#x, prot %#x) = %#x\n",
                         sec, want, (unsigned long long)off_val, (size_t)wsz, (unsigned)alloc_type, (unsigned)prot, (unsigned)st);
        }
        return st;
    };
    ADDR_REQ req;
    if (NTSTATUS st = ext_params(params, count, &req, &machine)) return trace(st);
    /* MemExtendedParameterImageMachine (Wine ntdll/tests/wow64.c, Windows 11): an image view only as the image's own
     * machine, one this system runs (x86-64, i386); any other is STATUS_NOT_SUPPORTED */
    if (machine && (img_machine = section_image_machine(sec)) && (machine != img_machine || (machine != 0x8664 && machine != 0x14c)))
        return trace(ST_NOT_SUPPORTED);
    if (req.Alignment) return trace(ST_INVALID_PARAMETER);   /* views take no alignment requirement (Windows, ntdll virtual.c tests) */
    if (req.LowestStartingAddress || req.HighestEndingAddress) {   /* pick the address, then map there */
        if (local_base) return trace(ST_INVALID_PARAMETER);
        if (is_pseudo_handle(sec, true)) return trace(ST_OBJECT_TYPE_MISMATCH);
        tt::Ref o = tt::handle(sec, 0);
        if (!o) return trace(ST_INVALID_HANDLE);
        if (o->type != TT_OBJ_MAPPING) return trace(ST_OBJECT_TYPE_MISMATCH);
        pid_t rpid = 0;
        if (NTSTATUS st = alloc_target(process, &rpid)) return trace(st);
        uint64_t off = (uint64_t)off_val;
        uintptr_t lo = (uintptr_t)req.LowestStartingAddress, hi = req.HighestEndingAddress ? (uintptr_t)req.HighestEndingAddress : tt_max_app_address();
        if (rpid) {
            if (lo) return trace(ST_NOT_SUPPORTED);
            NTSTATUS st = map_view(sec, process, &local_base, off, &local_size, alloc_type, prot, hi);
            if (st == ST_SUCCESS || st == ST_IMAGE_NOT_AT_BASE) {
                if (!tt_poke_copy(base, &local_base, sizeof local_base) || !tt_poke_copy(size, &local_size, sizeof local_size)) {
                    unmap_view(process, local_base);
                    return trace(ST_ACCESS_VIOLATION);
                }
            }
            return trace(st);
        }
        uint64_t msz = __atomic_load_n(&o->u.mapping.size, __ATOMIC_ACQUIRE);
        if (local_size > SIZE_MAX - 0xFFFu) return trace(ST_NO_MEMORY);
        if (!local_size && off >= msz) return trace(ST_INVALID_VIEW_SIZE);
        if (!local_size && msz - off > (uint64_t)(SIZE_MAX - 0xFFFFu)) return trace(ST_NO_MEMORY);
        SIZE_T n = page_up(local_size ? local_size : (SIZE_T)(msz - off));
        SIZE_T align = 0x10000;
        const bool top_down = (alloc_type & 0x100000u /* MEM_TOP_DOWN */) != 0;
        for (int tries = 0;; tries++) {   /* another thread may take the gap first */
            uintptr_t at = tt_vm_find(n, lo, hi, align, top_down);
            if (!at || at == (uintptr_t)-1) { at = (tries || top_down) ? 0 : gap_hint(lo, hi, n, align); if (!at) at = find_gap(lo, hi, n, align, top_down); }
            if (!at) return trace(ST_NO_MEMORY);
            void *b = (void *)at; SIZE_T sz = local_size;
            NTSTATUS st = map_view(sec, process, &b, off, &sz, alloc_type, prot);
            if ((st == ST_SUCCESS || st == ST_IMAGE_NOT_AT_BASE) && !top_down) gap_used(lo, hi, at + n);
            if (st != ST_CONFLICTING_ADDRESSES || tries == 8) {
                if (st == ST_SUCCESS || st == ST_IMAGE_NOT_AT_BASE) {
                    if (!tt_poke_copy(base, &b, sizeof b) || !tt_poke_copy(size, &sz, sizeof sz)) {
                        (alloc_type & 0x4000u /* MEM_REPLACE_PLACEHOLDER */) ? (void)tt_vm_unmap_view_preserve(b) : (void)unmap_view(process, b);
                        return trace(ST_ACCESS_VIOLATION);
                    }
                }
                return trace(st);
            }
        }
    }
    NTSTATUS st = map_view(sec, process, &local_base, (uint64_t)off_val, &local_size, alloc_type, prot);
    if (st == ST_SUCCESS || st == ST_IMAGE_NOT_AT_BASE) {
        if (!tt_poke_copy(base, &local_base, sizeof local_base) || !tt_poke_copy(size, &local_size, sizeof local_size)) {
            (alloc_type & 0x4000u /* MEM_REPLACE_PLACEHOLDER */) ? (void)tt_vm_unmap_view_preserve(local_base) : (void)unmap_view(process, local_base);
            return trace(ST_ACCESS_VIOLATION);
        }
    }
    return trace(st);
}
static WINAPI TT_NOSP NTSTATUS tt_NtMapViewOfSectionEx(HANDLE sec, HANDLE process, void **base, const LARGE_INTEGER *offset, SIZE_T *size,
                                                       ULONG alloc_type, ULONG prot, const EXT_PARAM *params, ULONG count)
{
    return nt_map_view_of_section_ex_impl(sec, process, base, offset, size, alloc_type, prot, params, count, true);
}
static WINAPI __attribute__((noinline, cold)) void trace_unmap_view_fail_ms(HANDLE process, void *addr, NTSTATUS st)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned unmap_fail_n[64];
    if (tt_trace_budget(&unmap_fail_n[(unsigned)st % 64u], "NtUnmapViewOfSection failures"))
        TT_TRACE("NtUnmapViewOfSection(proc %p, addr %p) = %#x\n", process, addr, (unsigned)st);
}
static WINAPI __attribute__((noinline)) NTSTATUS nt_unmap_view_of_section_ms(HANDLE process, void *addr)
{
    NTSTATUS st = (process == (HANDLE)(LONG_PTR)-1)
        ? (tt_unmap_view_local(addr, false) ? ST_SUCCESS : tt_memory_unmap_refused(addr))
        : unmap_view(process, addr);
    if (__builtin_expect(tt_debug, 0) && st < 0)
        trace_unmap_view_fail_ms(process, addr, st);
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_NtUnmapViewOfSection(HANDLE process, void *addr)
{
    return nt_unmap_view_of_section_ms(process, addr);
}
/* flags: MEM_UNMAP_WITH_TRANSIENT_BOOST (1) changes nothing here; MEM_PRESERVE_PLACEHOLDER (2): a view mapped into a
 * placeholder becomes the placeholder again (this process only) */
static NTSTATUS unmap_view_preserve(HANDLE process, void *addr)
{
    pid_t pid = 0;
    if (NTSTATUS st = alloc_target(process, &pid)) return st;
    return pid ? ST_NOT_SUPPORTED : tt_vm_unmap_view_preserve(addr);
}
static WINAPI __attribute__((noinline, cold)) void trace_unmap_view_ex_fail_ms(HANDLE process, void *addr, ULONG flags, NTSTATUS st)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned unmapex_fail_n[64];
    if (tt_trace_budget(&unmapex_fail_n[(unsigned)st % 64u], "NtUnmapViewOfSectionEx failures"))
        TT_TRACE("NtUnmapViewOfSectionEx(proc %p, addr %p, flags %#x) = %#x\n", process, addr, (unsigned)flags, (unsigned)st);
}
static WINAPI __attribute__((noinline)) NTSTATUS nt_unmap_view_of_section_ex_ms(HANDLE process, void *addr, ULONG flags)
{
    NTSTATUS st = (flags & ~3u) ? ST_INVALID_PARAMETER
                : (flags & 2u) ? unmap_view_preserve(process, addr)
                : (process == (HANDLE)(LONG_PTR)-1)
                  ? (tt_unmap_view_local(addr, false) ? ST_SUCCESS : tt_memory_unmap_refused(addr))
                  : unmap_view(process, addr);
    if (__builtin_expect(tt_debug, 0) && st < 0)
        trace_unmap_view_ex_fail_ms(process, addr, flags, st);
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_NtUnmapViewOfSectionEx(HANDLE process, void *addr, ULONG flags)
{
    if (__builtin_expect((flags & ~3u) != 0 && !tt_debug, 0)) return ST_INVALID_PARAMETER;
    return nt_unmap_view_of_section_ex_ms(process, addr, flags);
}
void tt_known_sec_forget(tt_object *obj) { forget_known_sec(obj); }
void tt_image_view_meta_record(tt_object *sec_obj, void *base, size_t size) { record_image_view_meta(sec_obj, base, size); }
void tt_image_view_meta_record_fd(int fd, void *base, size_t size) { record_image_view_meta_impl(nullptr, fd, base, size); }
void tt_image_view_meta_forget(const void *base) { forget_image_view_meta(base); }
/* Lookup canonical Windows path for a mapped SEC_IMAGE view (e.g. \KnownDlls\* or NtCreateSection(SEC_IMAGE)),
 * verifying the region is still a live MEM_IMAGE view at the recorded AllocationBase. */
bool tt_image_view_win_path(const void *addr, std::u16string *out)
{
    if (image_views_meta_bloom.empty()) return false;
    void *ebase = nullptr;
    std::u16string wp;
    {
        tt::SysvScopedRdLock lk(image_view_meta_lock);
        if (!image_views_meta) return false;
        auto it = image_views_meta->upper_bound((uintptr_t)addr);
        if (it != image_views_meta->begin()) {
            --it;
            const auto &e = it->second;
            if ((uintptr_t)addr >= (uintptr_t)e.base && (uintptr_t)addr < (uintptr_t)e.base + e.size) {
                ebase = e.base; wp = e.win_path;
            }
        }
    }
    if (!ebase || wp.empty()) return false;
    MBI m;
    if (query(addr, &m) && m.State != MEM_FREE_ && m.Type == MEM_IMAGE_ && m.AllocationBase == ebase) {
        if (out) *out = std::move(wp);
        return true;
    }
    tt::SysvScopedWrLock lk(image_view_meta_lock);
    if (image_views_meta) {
        auto it = image_views_meta->find((uintptr_t)ebase);
        if (it != image_views_meta->end() && it->second.win_path == wp) {
            image_views_meta->erase(it);
            image_views_meta_bloom.remove_locked((uintptr_t)ebase);
        }
    }
    return false;
}
/* Windows (kernel32 virtual.c tests): no allocation at an address -> STATUS_INVALID_ADDRESS, private memory
 * -> STATUS_CONFLICTING_ADDRESSES; a data view matches only itself (another view, even of the same
 * section, does not); an image matches images of the same file and data views of its file, but a data
 * view never matches an image (the comparison goes from a's file to b) */
static WINAPI NTSTATUS tt_NtAreMappedFilesTheSame(const void *a, const void *b)
{
    MBI m1, m2;
    if (!query(a, &m1) || !query(b, &m2) || m1.State == MEM_FREE_ || m2.State == MEM_FREE_) return ST_INVALID_ADDRESS;
    /* builtin DLLs' small fake images count as images too */
    mod_snap sa, sb;
    {
        tt::ModListRead rd;
        if (tt_module *ma = tt::find_module_by_addr_locked(a)) {
            sa.found = true; sa.base = ma->base;
            if (ma->unix_path) sa.unix_path = ma->unix_path;
            if (ma->win_path) sa.win_path.assign((const char16_t *)ma->win_path);
        }
        if (tt_module *mb = tt::find_module_by_addr_locked(b)) {
            sb.found = true; sb.base = mb->base;
            if (mb->unix_path) sb.unix_path = mb->unix_path;
            if (mb->win_path) sb.win_path.assign((const char16_t *)mb->win_path);
        }
    }
    if (sa.found) { m1.Type = MEM_IMAGE_; m1.AllocationBase = sa.base; }
    if (sb.found) { m2.Type = MEM_IMAGE_; m2.AllocationBase = sb.base; }
    if ((m1.Type != MEM_MAPPED_ && m1.Type != MEM_IMAGE_) || (m2.Type != MEM_MAPPED_ && m2.Type != MEM_IMAGE_)) return ST_CONFLICTING_ADDRESSES;
    if (m1.AllocationBase == m2.AllocationBase) return ST_SUCCESS;   /* the same view or image */
    if (m1.Type == MEM_MAPPED_) return ST_NOT_SAME_DEVICE;
    image_id id1;
    if (!resolve_image_id(a, m1, sa, &id1)) return ST_NOT_SAME_DEVICE;
    if (m2.Type == MEM_IMAGE_) {
        image_id id2;
        if (!resolve_image_id(b, m2, sb, &id2)) return ST_NOT_SAME_DEVICE;
        if (id1.has_file && id2.has_file && id1.dev == id2.dev && id1.ino == id2.ino) return ST_SUCCESS;
        if (!id1.win_path.empty() && !id2.win_path.empty() && eq_u16_ci(id1.win_path, id2.win_path)) return ST_SUCCESS;
        return ST_NOT_SAME_DEVICE;
    }
    dev_t d2; ino_t i2;
    return id1.has_file && mapped_file_of(b, &d2, &i2) && id1.dev == d2 && id1.ino == i2 ? ST_SUCCESS : ST_NOT_SAME_DEVICE;
}

/* ================================================================== virtual memory */

/* Bug: NtAllocateVirtualMemory passed everything to VirtualAlloc: zero_bits was ignored (LuaJIT's low-2-GiB
 * allocations landed anywhere), every failure was STATUS_NO_MEMORY, the process handle was not looked at,
 * and base/size came back unrounded for an address inside a page. */
static NTSTATUS alloc_writeback(pid_t pid, ULONG type, ULONG prot, void **base, SIZE_T *size, void *local_base, SIZE_T local_size)
{
    if (!pid && (type & MEM_COMMIT_) && !(type & MEM_RESERVE_)) {
        DWORD bp = prot & 0xFF;
        bool denies_write = (prot & 0x100 /* PAGE_GUARD */) ||
                            (bp != 0x04 && bp != 0x08 && bp != 0x40 && bp != 0x80);
        if (denies_write) {
            auto overlaps = [&](const void *ptr, size_t n) {
                uintptr_t a = (uintptr_t)ptr, e = a + n;
                uintptr_t lb = (uintptr_t)local_base, le = lb + local_size;
                return e > lb && a < le;
            };
            if (overlaps(base, sizeof *base) || overlaps(size, sizeof *size))
                return (prot & 0x100) ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
        }
    }
    memcpy(base, &local_base, sizeof local_base);
    memcpy(size, &local_size, sizeof local_size);
    return ST_SUCCESS;
}
static WINAPI NTSTATUS nt_allocate_virtual_memory_impl(HANDLE process, void **base, ULONG_PTR zero_bits, SIZE_T *size, ULONG type, ULONG prot, bool probe_args)
{
    if (probe_args) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(base, sizeof *base, &pst)) return pst;
        if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    } else if (!base || !size) {
        return ST_ACCESS_VIOLATION;
    }
    void *local_base = NULL;
    SIZE_T local_size = 0;
    if (!tt_peek_copy(&local_base, base, sizeof local_base) || !tt_peek_copy(&local_size, size, sizeof local_size))
        return ST_ACCESS_VIOLATION;
    pid_t pid;
    if (NTSTATUS st = alloc_target(process, &pid)) return st;
    uintptr_t limit;
    /* Win11 26100: 22..31 zero bits are STATUS_INVALID_PARAMETER (older Windows: _3, still that for a too small mask) */
    if (!zero_bits_limit(zero_bits, &limit)) return zero_bits < 32 ? ST_INVALID_PARAMETER : ST_INVALID_PARAMETER_3;
    const ULONG known = MEM_COMMIT_ | MEM_RESERVE_ | 0x80000 /* MEM_RESET */ | 0x1000000 /* MEM_RESET_UNDO */ | 0x100000 /* MEM_TOP_DOWN */ |
                        0x200000 /* MEM_WRITE_WATCH */ | 0x400000 /* MEM_PHYSICAL */ | 0x20000000 /* MEM_LARGE_PAGES */;
    if (!type || (type & (0x40000 /* MEM_RESERVE_PLACEHOLDER */ | 0x4000 /* MEM_REPLACE_PLACEHOLDER */ | 0xFFFu))) return ST_INVALID_PARAMETER;
    if ((type & ~known) || !(type & (MEM_COMMIT_ | MEM_RESERVE_ | 0x80000 | 0x1000000))) return ST_INVALID_PARAMETER_5;   /* AT_ROUND_TO_PAGE: not here */
    if ((type & (MEM_COMMIT_ | MEM_RESERVE_ | 0x80000 /* MEM_RESET: ignored, but Win11 26100 checks it */)) && !tt_valid_alloc_prot(prot))
        return (prot & 0xF000u) ? ST_NOT_SUPPORTED : ST_INVALID_PAGE_PROTECTION;
    ADDR_REQ req = {};
    if (limit && !local_base) {   /* with an address the caller chose, zero_bits places nothing */
        uintptr_t max = tt_max_app_address();
        /* Win10 1809+ / Win11 26100 (ntdll:virtual:169): MEM_TOP_DOWN with limit < size (e.g. zb=20, 0xFFF < 0x1000) -> STATUS_CONFLICTING_ADDRESSES */
        if (limit < 0x10000 + page_up(local_size) - 1)
            return ((type & 0x100000) && limit < page_up(local_size)) ? ST_CONFLICTING_ADDRESSES : ST_NO_MEMORY;
        req.HighestEndingAddress = (void *)(limit < max ? limit : max);
    }
    NTSTATUS st = pid ? alloc_remote(pid, &local_base, &local_size, type, prot, (uintptr_t)req.HighestEndingAddress)
                      : alloc_ex(&local_base, &local_size, type, prot, req);
    if (st != ST_SUCCESS) return st;
    return alloc_writeback(pid, type, prot, base, size, local_base, local_size);
}
static WINAPI __attribute__((noinline)) NTSTATUS nt_allocate_virtual_memory_slow_ms(HANDLE process, void **base, ULONG_PTR zero_bits, SIZE_T *size, ULONG type, ULONG prot)
{
    return nt_allocate_virtual_memory_impl(process, base, zero_bits, size, type, prot, true);
}
#ifdef __x86_64__
extern WINAPI void *tt_virtual_alloc_small_fast_ms(SIZE_T size, DWORD prot, SIZE_T *out_size);   /* kernel32_vm.cpp */
#endif
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_alloc_fast_poke_fail_ms(void **base, void *old_base, void *r, bool release)
{
    if (release) {
        (void)tt_poke(base, old_base);
        tt_virtual_free(r, 0, 0x8000 /* MEM_RELEASE */);
    }
    return ST_ACCESS_VIOLATION;
}
static WINAPI TT_NOSP NTSTATUS tt_NtAllocateVirtualMemory(HANDLE process, void **base, ULONG_PTR zero_bits, SIZE_T *size, ULONG type, ULONG prot)
{
    if (__builtin_expect(process == (HANDLE)(LONG_PTR)-1 && zero_bits == 0, 1)) {
        const bool fast_commit = (type == MEM_COMMIT_ && (prot == 0x04u || prot == 0x40u));
#ifdef __x86_64__
        const bool fast_alloc = (type == (MEM_COMMIT_ | MEM_RESERVE_) && (prot == 0x04u || prot == 0x02u));
        if (__builtin_expect(fast_commit || fast_alloc, 1)) {
#else
        if (__builtin_expect(fast_commit, 1)) {
#endif
            NTSTATUS pst = ST_ACCESS_VIOLATION;
            if (__builtin_expect(!tt_probe_write_range(base, sizeof *base, &pst), 0)) return pst;
            if (__builtin_expect(!tt_probe_write_range(size, sizeof *size, &pst), 0)) return pst;
            void *lb = NULL, *ls_raw = NULL;
            if (__builtin_expect(tt_peek_ptr(base, &lb) && tt_peek_ptr(size, &ls_raw), 1)) {
                SIZE_T ls = (SIZE_T)(uintptr_t)ls_raw;
                if (ls != 0 && ls <= 0x10000u) {
                    SIZE_T out_sz = 0;
                    void *r = NULL;
                    if (fast_commit) {
                        if (lb != NULL) r = tt_virtual_commit_fast_ms(lb, ls, prot, &out_sz);
                    }
#ifdef __x86_64__
                    else if (lb == NULL) {
                        r = tt_virtual_alloc_small_fast_ms(ls, prot, &out_sz);
                    }
#endif
                    if (__builtin_expect(r != NULL, 1)) {
                        if (__builtin_expect(tt_poke(base, r) && tt_poke(size, out_sz), 1))
                            return ST_SUCCESS;
                        return nt_alloc_fast_poke_fail_ms(base, lb, r, !fast_commit);
                    }
                }
            }
        }
    }
    return nt_allocate_virtual_memory_slow_ms(process, base, zero_bits, size, type, prot);
}
NTSTATUS tt_nt_allocate_virtual_memory_internal(HANDLE hp, void **base, ULONG_PTR zero_bits, SIZE_T *size, ULONG type, ULONG prot)
{
    return nt_allocate_virtual_memory_impl(hp, base, zero_bits, size, type, prot, false);
}
static WINAPI NTSTATUS nt_allocate_virtual_memory_ex_impl(HANDLE process, void **base, SIZE_T *size, ULONG type, ULONG prot, const EXT_PARAM *params, ULONG count, bool probe_args)
{
    if (probe_args) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(base, sizeof *base, &pst)) return pst;
        if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    } else if (!base || !size) {
        return ST_ACCESS_VIOLATION;
    }
    void *local_base = NULL;
    SIZE_T local_size = 0;
    if (!tt_peek_copy(&local_base, base, sizeof local_base) || !tt_peek_copy(&local_size, size, sizeof local_size))
        return ST_ACCESS_VIOLATION;
    pid_t pid;
    if (NTSTATUS st = alloc_target(process, &pid)) return st;
    if (!(type & (MEM_COMMIT_ | MEM_RESERVE_ | 0x80000 /* MEM_RESET */ | 0x1000000 /* MEM_RESET_UNDO */))) return ST_INVALID_PARAMETER;
    if ((type & (MEM_COMMIT_ | MEM_RESERVE_ | 0x80000)) && !tt_valid_alloc_prot(prot)) return ST_INVALID_PAGE_PROTECTION;
    ADDR_REQ req;
    if (NTSTATUS st = ext_params(params, count, &req)) return st;
    if (type & (0x40000 /* MEM_RESERVE_PLACEHOLDER */ | 0x4000 /* MEM_REPLACE_PLACEHOLDER */)) {
        /* Placeholders: reserved with MEM_RESERVE | MEM_RESERVE_PLACEHOLDER [| MEM_TOP_DOWN] and PAGE_NOACCESS,
         * replaced at their address with MEM_RESERVE [| MEM_COMMIT] [| MEM_WRITE_WATCH] [| MEM_LARGE_PAGES] | MEM_REPLACE_PLACEHOLDER,
         * or with MEM_RESERVE | MEM_PHYSICAL | MEM_REPLACE_PLACEHOLDER and PAGE_READWRITE (Win11 26100; PAGE_READONLY: C000009A). */
        bool reserve = type & 0x40000, replace = type & 0x4000;
        if (reserve == replace || !(type & MEM_RESERVE_)) return ST_INVALID_PARAMETER;
        if (reserve && ((type & ~(MEM_RESERVE_ | 0x40000u | 0x100000u)) || prot != 1 /* PAGE_NOACCESS */)) return ST_INVALID_PARAMETER;
        const bool physical = replace && type == (MEM_RESERVE_ | 0x4000u | 0x400000u) && (prot == 2 || prot == 4);
        if (replace && (((type & ~(MEM_RESERVE_ | MEM_COMMIT_ | 0x4000u | 0x200000u | 0x20000000u)) && !physical) || !local_base)) return ST_INVALID_PARAMETER;
        if (physical && prot == 2) return (NTSTATUS)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
        if (pid) return ST_NOT_SUPPORTED;
    }
    if (pid) {   /* another process: an upper limit can be placed there; a lower one or an alignment not (yet) */
        if (req.LowestStartingAddress || req.Alignment) return ST_NOT_SUPPORTED;
    }
    NTSTATUS st = pid ? alloc_remote(pid, &local_base, &local_size, type, prot, (uintptr_t)req.HighestEndingAddress)
                      : alloc_ex(&local_base, &local_size, type, prot, req);
    if (st != ST_SUCCESS) return st;
    return alloc_writeback(pid, type, prot, base, size, local_base, local_size);
}
static WINAPI __attribute__((noinline)) NTSTATUS nt_allocate_virtual_memory_ex_slow_ms(HANDLE process, void **base, SIZE_T *size, ULONG type, ULONG prot, const EXT_PARAM *params, ULONG count)
{
    return nt_allocate_virtual_memory_ex_impl(process, base, size, type, prot, params, count, true);
}
static WINAPI TT_NOSP NTSTATUS tt_NtAllocateVirtualMemoryEx(HANDLE process, void **base, SIZE_T *size, ULONG type, ULONG prot, const EXT_PARAM *params, ULONG count)
{
    if (__builtin_expect(count == 0 && process == (HANDLE)(LONG_PTR)-1, 1)) {
        const bool fast_commit = (type == MEM_COMMIT_ && (prot == 0x04u || prot == 0x40u));
#ifdef __x86_64__
        const bool fast_alloc = (type == (MEM_COMMIT_ | MEM_RESERVE_) && (prot == 0x04u || prot == 0x02u));
        if (__builtin_expect(fast_commit || fast_alloc, 1)) {
#else
        if (__builtin_expect(fast_commit, 1)) {
#endif
            NTSTATUS pst = ST_ACCESS_VIOLATION;
            if (__builtin_expect(!tt_probe_write_range(base, sizeof *base, &pst), 0)) return pst;
            if (__builtin_expect(!tt_probe_write_range(size, sizeof *size, &pst), 0)) return pst;
            void *lb = NULL, *ls_raw = NULL;
            if (__builtin_expect(tt_peek_ptr(base, &lb) && tt_peek_ptr(size, &ls_raw), 1)) {
                SIZE_T ls = (SIZE_T)(uintptr_t)ls_raw;
                if (ls != 0 && ls <= 0x10000u) {
                    SIZE_T out_sz = 0;
                    void *r = NULL;
                    if (fast_commit) {
                        if (lb != NULL) r = tt_virtual_commit_fast_ms(lb, ls, prot, &out_sz);
                    }
#ifdef __x86_64__
                    else if (lb == NULL) {
                        r = tt_virtual_alloc_small_fast_ms(ls, prot, &out_sz);
                    }
#endif
                    if (__builtin_expect(r != NULL, 1)) {
                        if (__builtin_expect(tt_poke(base, r) && tt_poke(size, out_sz), 1))
                            return ST_SUCCESS;
                        return nt_alloc_fast_poke_fail_ms(base, lb, r, !fast_commit);
                    }
                }
            }
        }
    }
    return nt_allocate_virtual_memory_ex_slow_ms(process, base, size, type, prot, params, count);
}
/* MAP_PROCESS (1): resident in the working set; MAP_SYSTEM (2) needs a privilege programs lack */
static WINAPI NTSTATUS nt_lock_virtual_memory_impl(HANDLE process, void **base, SIZE_T *size, ULONG type, bool probe_args, const void *caller)
{
    if (probe_args) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(base, sizeof *base, &pst)) return pst;
        if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    }
    if (NTSTATUS st = process_status(process)) return st;
    if (type != 1 && type != 2 && type != 3) return ST_INVALID_PARAMETER;
    if ((type & 2) && !tt_privilege_enabled(4 /* SeLockMemoryPrivilege */)) return (NTSTATUS)0xC0000061;   /* STATUS_PRIVILEGE_NOT_HELD */
    void *b = nullptr; SIZE_T sz = 0;
    if (!tt_peek_copy(&b, base, sizeof b) || !tt_peek_copy(&sz, size, sizeof sz)) return ST_ACCESS_VIOLATION;
    uintptr_t b0 = (uintptr_t)b, a = b0 & ~(uintptr_t)0xFFF;
    if (!sz || past_user64(b0, sz)) return ST_INVALID_PARAMETER;
    uintptr_t e = page_up((uint64_t)b0 + sz);
    if (b0 + sz < b0 || e <= a) return ST_ACCESS_VIOLATION;   /* 32-bit wraparound (sweep111 q1440.vm.*.VirtualLock.*) */
    for (uintptr_t p = a; p < e;) {   /* every page committed and accessible */
        MBI m;
        if (!query((void *)p, &m) || !m.RegionSize || m.State != MEM_COMMIT_ || (m.Protect & 0x1 /* PAGE_NOACCESS */)) return ST_ACCESS_VIOLATION;
        if (m.Protect & 0x100 /* PAGE_GUARD */) {
            /* Windows NtLockVirtualMemory lifts PAGE_GUARD atomically under mem_lock (without triggering write watches)
             * and fails STATUS_GUARD_PAGE_VIOLATION. If another thread already modified p, re-query p. */
            extern bool tt_vm_consume_guard_page(uintptr_t addr);
            if (tt_vm_consume_guard_page(p)) return (NTSTATUS)0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */;
            continue;
        }
        uintptr_t next = (uintptr_t)m.BaseAddress + m.RegionSize;
        if (next <= p) break;
        p = next;
    }
    extern bool tt_vm_any_locked;   /* kernel32_vm.cpp */
    __atomic_store_n(&tt_vm_any_locked, true, __ATOMIC_RELAXED);
    extern bool tt_vm_ws_materialize(const void *addr, size_t len);   /* kernel32_vm.cpp */
    tt_vm_ws_materialize((void *)a, e - a);   /* pages out of the working set (PAGE_NOACCESS and back) have no access on the host: mlock would fail */
    if (mlock((void *)a, e - a)) return errno == ENOMEM || errno == EPERM || errno == EAGAIN ? ST_WORKING_SET_QUOTA : ST_INVALID_PARAMETER;
    extern bool tt_ws_watch_enabled;
    extern void tt_ws_watch_record_range(void *pc, void *base, size_t pages);
    if (__builtin_expect(__atomic_load_n(&tt_ws_watch_enabled, __ATOMIC_RELAXED), 0)) {
        extern const void *tt_sud_unwrap_caller(const void *ra);
        const void *pc = probe_args ? tt_sud_unwrap_caller(caller) : caller;
        tt_ws_watch_record_range(const_cast<void *>(pc), (void *)a, (size_t)((e - a) >> 12));
    }
    void *ab = (void *)a; SIZE_T len = e - a;
    if (!tt_poke_copy(base, &ab, sizeof ab) || !tt_poke_copy(size, &len, sizeof len)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_NtLockVirtualMemory(HANDLE process, void **base, SIZE_T *size, ULONG type)
{
    return nt_lock_virtual_memory_impl(process, base, size, type, true, __builtin_return_address(0));
}
static WINAPI NTSTATUS nt_unlock_virtual_memory_impl(HANDLE process, void **base, SIZE_T *size, ULONG type, bool probe_args)
{
    if (probe_args) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(base, sizeof *base, &pst)) return pst;
        if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    }
    if (NTSTATUS st = process_status(process)) return st;
    if (type != 1 && type != 2 && type != 3) return ST_INVALID_PARAMETER;
    if ((type & 2) && !tt_privilege_enabled(4 /* SeLockMemoryPrivilege */)) return (NTSTATUS)0xC0000061;
    void *b = nullptr; SIZE_T sz = 0;
    if (!tt_peek_copy(&b, base, sizeof b) || !tt_peek_copy(&sz, size, sizeof sz)) return ST_ACCESS_VIOLATION;
    uintptr_t b0 = (uintptr_t)b, a = b0 & ~(uintptr_t)0xFFF;
    if (!sz || past_user64(b0, sz)) return ST_INVALID_PARAMETER;
    uintptr_t e = page_up((uint64_t)b0 + sz);
    if (b0 + sz < b0 || e <= a) return ST_NOT_LOCKED;   /* 32-bit wraparound (sweep111 q1440.vm.*.VirtualUnlock.*) */
    /* Only locked pages unlock, the first one decides. The kernel is asked, so memory that was freed and mapped again does not
     * count as locked: msync refuses a locked page with EBUSY, and with MS_ASYNC does nothing to another one. */
    if (!msync((void *)a, 4096, MS_ASYNC | MS_INVALIDATE) || errno != EBUSY) return ST_NOT_LOCKED;
    munlock((void *)a, e - a);
    void *ab = (void *)a; SIZE_T len = e - a;
    if (!tt_poke_copy(base, &ab, sizeof ab) || !tt_poke_copy(size, &len, sizeof len)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_NtUnlockVirtualMemory(HANDLE process, void **base, SIZE_T *size, ULONG type)
{
    return nt_unlock_virtual_memory_impl(process, base, size, type, true);
}
static WINAPI NTSTATUS nt_flush_virtual_memory_impl(HANDLE process, void **base, SIZE_T *size, void *iosb, bool probe_args)
{
    if (probe_args) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(base, sizeof *base, &pst)) return pst;
        if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
        if (iosb && !tt_probe_write_iosb(iosb, &pst)) return pst;
    }
    if (NTSTATUS st = process_status(process)) return st;
    void *b = nullptr; SIZE_T sz = 0;
    if (!tt_peek_copy(&b, base, sizeof b) || !tt_peek_copy(&sz, size, sizeof sz)) return ST_ACCESS_VIOLATION;
    MBI m;
    /* Win11 26100: both unmapped (MEM_FREE) and VirtualAlloc (MEM_PRIVATE) ranges return STATUS_NOT_MAPPED_VIEW. */
    if (!query(b, &m) || m.State == MEM_FREE_ || m.Type == MEM_PRIVATE_) return ST_NOT_MAPPED_VIEW;
    uintptr_t b0 = (uintptr_t)b, a = b0 & ~(uintptr_t)0xFFF;
    SIZE_T n;
    if (sz) {
        if (b0 + sz < b0) return ST_INVALID_PARAMETER;
        uintptr_t e = page_up((uint64_t)b0 + sz);
        if (e <= a) return ST_INVALID_PARAMETER;
        n = e - a;
    } else {   /* 0: to the end of the view (its regions share the allocation base) */
        uintptr_t end = (uintptr_t)m.BaseAddress + m.RegionSize;
        if (end <= (uintptr_t)m.BaseAddress) n = (SIZE_T)(0 - a);
        else {
            for (MBI r; query((void *)end, &r) && r.RegionSize && r.State != MEM_FREE_ && r.AllocationBase == m.AllocationBase; ) {
                uintptr_t next = (uintptr_t)r.BaseAddress + r.RegionSize;
                if (next <= end) { end = 0; break; }
                end = next;
            }
            n = end - a;
        }
    }
    /* Windows starts writing the dirty pages and does not wait for the disk (durability is FlushFileBuffers'
     * job); MS_SYNC waited for the writeback, ~3 ms per dirty page on btrfs */
    if (m.Type == MEM_MAPPED_ && m.State == MEM_COMMIT_) msync((void *)a, n, MS_ASYNC);
    if (iosb) {
        NTSTATUS zst = 0;
        ULONG_PTR zinfo = 0;
        if (!tt_poke_copy(iosb, &zst, sizeof zst) ||
            !tt_poke_copy((uint8_t *)iosb + sizeof(ULONG_PTR), &zinfo, sizeof zinfo))
            return ST_ACCESS_VIOLATION;
    }
    void *ab = (void *)a;
    if (!tt_poke_copy(base, &ab, sizeof ab) || !tt_poke_copy(size, &n, sizeof n)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_NtFlushVirtualMemory(HANDLE process, void **base, SIZE_T *size, void *iosb)
{
    return nt_flush_virtual_memory_impl(process, base, size, iosb, true);
}
WINAPI NTSTATUS tt_nt_flush_virtual_memory_internal(HANDLE hp, void **base, SIZE_T *size, void *iosb)
{
    return nt_flush_virtual_memory_impl(hp, base, size, iosb, false);
}

struct VM_RANGE_ENTRY_ { void *VirtualAddress; SIZE_T NumberOfBytes; };
static_assert(sizeof(VM_RANGE_ENTRY_) == (TT_64 ? 16 : 8), "MEMORY_RANGE_ENTRY size");
static_assert(offsetof(VM_RANGE_ENTRY_, NumberOfBytes) == (TT_64 ? 8 : 4), "MEMORY_RANGE_ENTRY.NumberOfBytes");

struct CFG_CALL_TARGET_INFO_ { ULONG_PTR Offset; ULONG_PTR Flags; };
static_assert(sizeof(CFG_CALL_TARGET_INFO_) == (TT_64 ? 16 : 8), "CFG_CALL_TARGET_INFO size");

struct CFG_CALL_TARGET_LIST_INFO_ {
    ULONG NumberOfEntries;
    ULONG Reserved;
    ULONG *NumberOfEntriesProcessed;
    CFG_CALL_TARGET_INFO_ *CallTargetInfo;
    void *Section;
    alignas(8) uint64_t FileOffset;
};
static_assert(sizeof(CFG_CALL_TARGET_LIST_INFO_) == (TT_64 ? 40 : 32), "CFG_CALL_TARGET_LIST_INFORMATION size");
static_assert(offsetof(CFG_CALL_TARGET_LIST_INFO_, Section) == (TT_64 ? 24 : 16), "CFG_CALL_TARGET_LIST_INFORMATION.Section");
static_assert(offsetof(CFG_CALL_TARGET_LIST_INFO_, FileOffset) == (TT_64 ? 32 : 24), "CFG_CALL_TARGET_LIST_INFORMATION.FileOffset");

static NTSTATUS vm_check_process(HANDLE process, DWORD need_any, bool *self_out)
{
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(process, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, need_any)) return ST_ACCESS_DENIED;
    *self_out = !r || tt_process_is_self(r.get());
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtSetInformationVirtualMemory(HANDLE process, ULONG info_class,
                                                        ULONG_PTR count, void *addresses,
                                                        void *info, ULONG info_len)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    switch (info_class) {
    case 0: { /* VmPrefetchInformation */
        if (!info) return ST_INVALID_PARAMETER_5;
        if (info_len != sizeof(ULONG)) return ST_INVALID_PARAMETER_6;
        if (!count) return ST_INVALID_PARAMETER_3;
        if (count > SIZE_MAX / sizeof(VM_RANGE_ENTRY_)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(info, sizeof(ULONG), &pst)) return pst;
        if (!tt_probe_read_range(addresses, count * sizeof(VM_RANGE_ENTRY_), &pst)) return pst;
        bool self = false;
        if (NTSTATUS st = vm_check_process(process, 0x18 /* PROCESS_VM_OPERATION | PROCESS_VM_READ */, &self)) return st;
        ULONG flags = 0;
        if (!tt_peek_copy(&flags, info, sizeof flags)) return ST_ACCESS_VIOLATION;
        if (flags) return ST_INVALID_PARAMETER_5;
        VM_RANGE_ENTRY_ stack_ranges[16];
        VM_RANGE_ENTRY_ *ranges = stack_ranges;
        VM_RANGE_ENTRY_ *heap_ranges = NULL;
        if (self && count > 16) {
            heap_ranges = (VM_RANGE_ENTRY_ *)malloc((size_t)count * sizeof *heap_ranges);
            if (!heap_ranges) return ST_NO_MEMORY;
            ranges = heap_ranges;
        }
        for (ULONG_PTR i = 0; i < count; i++) {
            VM_RANGE_ENTRY_ e;
            if (!tt_peek_copy(&e, (const char *)addresses + i * sizeof e, sizeof e)) {
                free(heap_ranges);
                return ST_ACCESS_VIOLATION;
            }
            if (!e.NumberOfBytes || e.NumberOfBytes > ~(uintptr_t)0 - (uintptr_t)e.VirtualAddress) {
                free(heap_ranges);
                return ST_INVALID_PARAMETER_4;
            }
            if (self) ranges[i] = e;
        }
        if (self) {
            for (ULONG_PTR i = 0; i < count; i++) {
                uintptr_t lo = (uintptr_t)ranges[i].VirtualAddress & ~(uintptr_t)0xFFF;
                uintptr_t raw_end = (uintptr_t)ranges[i].VirtualAddress + ranges[i].NumberOfBytes;
                uintptr_t hi = raw_end > ~(uintptr_t)0 - 0xFFF ? (~(uintptr_t)0 & ~(uintptr_t)0xFFF) : ((raw_end + 0xFFF) & ~(uintptr_t)0xFFF);
                if (hi > lo) madvise((void *)lo, hi - lo, MADV_WILLNEED);
            }
        }
        free(heap_ranges);
        return ST_SUCCESS;
    }
    case 1: { /* VmPagePriorityInformation */
        if (!info) return ST_INVALID_PARAMETER_5;
        if (info_len != sizeof(ULONG)) return ST_INVALID_PARAMETER_6;
        if (!count) return ST_INVALID_PARAMETER_3;
        if (count > SIZE_MAX / sizeof(VM_RANGE_ENTRY_)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(info, sizeof(ULONG), &pst)) return pst;
        if (!tt_probe_read_range(addresses, count * sizeof(VM_RANGE_ENTRY_), &pst)) return pst;
        bool self = false;
        if (NTSTATUS st = vm_check_process(process, 0x08 /* PROCESS_VM_OPERATION */, &self)) return st;
        ULONG prio = 0;
        if (!tt_peek_copy(&prio, info, sizeof prio)) return ST_ACCESS_VIOLATION;
        if (prio > 5) return ST_INVALID_PARAMETER_5;
        for (ULONG_PTR i = 0; i < count; i++) {
            VM_RANGE_ENTRY_ e;
            if (!tt_peek_copy(&e, (const char *)addresses + i * sizeof e, sizeof e)) return ST_ACCESS_VIOLATION;
            if (!e.NumberOfBytes || e.NumberOfBytes > ~(uintptr_t)0 - (uintptr_t)e.VirtualAddress)
                return ST_INVALID_PARAMETER_4;
        }
        return ST_SUCCESS;
    }
    case 2: { /* VmCfgCallTargetInformation */
        if (!info) return ST_INVALID_PARAMETER_5;
        if (info_len != sizeof(CFG_CALL_TARGET_LIST_INFO_) &&
            info_len != offsetof(CFG_CALL_TARGET_LIST_INFO_, Section))
            return ST_INVALID_PARAMETER_6;
        if (count != 1) return ST_INVALID_PARAMETER_3;
        if (!tt_probe_read_range(info, info_len, &pst)) return pst;
        if (!tt_probe_read_range(addresses, sizeof(VM_RANGE_ENTRY_), &pst)) return pst;
        bool self = false;
        if (NTSTATUS st = vm_check_process(process, 0x08 /* PROCESS_VM_OPERATION */, &self)) return st;
        VM_RANGE_ENTRY_ range;
        if (!tt_peek_copy(&range, addresses, sizeof range)) return ST_ACCESS_VIOLATION;
        if (!range.NumberOfBytes || range.NumberOfBytes > ~(uintptr_t)0 - (uintptr_t)range.VirtualAddress)
            return ST_INVALID_PARAMETER_4;
        CFG_CALL_TARGET_LIST_INFO_ cfg = {};
        if (!tt_peek_copy(&cfg, info, info_len)) return ST_ACCESS_VIOLATION;
        if (cfg.Reserved) return ST_INVALID_PARAMETER_5;
        if (cfg.NumberOfEntriesProcessed && !tt_probe_write_range(cfg.NumberOfEntriesProcessed, sizeof(ULONG), &pst))
            return pst;
        if (cfg.NumberOfEntries > 0) {
            if (cfg.NumberOfEntries > SIZE_MAX / sizeof(CFG_CALL_TARGET_INFO_)) return ST_ACCESS_VIOLATION;
            if (!tt_probe_write_range(cfg.CallTargetInfo, cfg.NumberOfEntries * sizeof(CFG_CALL_TARGET_INFO_), &pst))
                return pst;
        }
        for (ULONG i = 0; i < cfg.NumberOfEntries; i++) {
            CFG_CALL_TARGET_INFO_ ent;
            if (!tt_peek_copy(&ent, (const char *)cfg.CallTargetInfo + i * sizeof ent, sizeof ent))
                return ST_ACCESS_VIOLATION;
            if (ent.Offset >= range.NumberOfBytes) {
                if (cfg.NumberOfEntriesProcessed && !tt_poke_copy(cfg.NumberOfEntriesProcessed, &i, sizeof i))
                    return ST_ACCESS_VIOLATION;
                return ST_INVALID_PARAMETER_5;
            }
            ent.Flags |= 0x2u; /* CFG_CALL_TARGET_PROCESSED */
            if (!tt_poke_copy((char *)cfg.CallTargetInfo + i * sizeof ent, &ent, sizeof ent))
                return ST_ACCESS_VIOLATION;
        }
        if (cfg.NumberOfEntriesProcessed) {
            ULONG done = cfg.NumberOfEntries;
            if (!tt_poke_copy(cfg.NumberOfEntriesProcessed, &done, sizeof done))
                return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    default:
        return ST_INVALID_PARAMETER_2;
    }
}

static bool ws_record_pages(uintptr_t base, size_t count, ULONG_PTR mm, bool check_shared, unsigned char *vec, char *out, SIZE_T cap, SIZE_T *n)
{
    extern bool tt_vm_page_is_private(const void *va);
    extern bool tt_vm_page_ws_evicted(const void *va);
    auto record_one = [&](uintptr_t pg) -> bool {
        if (tt_vm_page_ws_evicted((const void *)pg)) return true;
        if (*n < cap) {
            ULONG_PTR flags = mm;
            if (check_shared && !tt_vm_page_is_private((const void *)pg))
                flags |= (1u << 5) | (1u << 8);   /* shared image/view: ShareCount=1, Shared=1 */
            ULONG_PTR entry = pg | flags;
            if (!tt_poke_copy(out + (*n) * sizeof(ULONG_PTR), &entry, sizeof entry)) return false;
        }
        (*n)++;
        return true;
    };
    auto emit = [&](uintptr_t a, size_t cnt) -> bool {
        for (size_t i = 0; i < cnt; i++)
            if ((vec[i] & 1) && !record_one(a + i * 4096)) return false;
        return true;
    };
    if (!mincore((void *)base, count * 4096, vec)) return emit(base, count);
    if (errno != ENOMEM || count <= 1) return true;
    /* One concurrently unmapped page fails the whole mincore slice with ENOMEM: fall back to smaller chunks so
     * unrelated resident pages in the 4 MiB slice are not dropped. */
    for (size_t off = 0; off < count; ) {
        size_t sub = count - off < 16 ? count - off : 16;
        uintptr_t a = base + off * 4096;
        if (!mincore((void *)a, sub * 4096, vec)) {
            if (!emit(a, sub)) return false;
        } else if (errno == ENOMEM && sub > 1) {
            for (size_t i = 0; i < sub; i++) {
                unsigned char b = 0;
                if (!mincore((void *)(a + i * 4096), 4096, &b) && (b & 1))
                    if (!record_one(a + i * 4096)) return false;
            }
        }
        off += sub;
    }
    return true;
}

/* NtQueryVirtualMemory's MemoryWorkingSetInformation (this process): MEMORY_WORKING_SET_INFORMATION, a ULONG_PTR
 * NumberOfEntries and one ULONG_PTR block per resident page - Protection:5 (the MM_* protection, not PAGE_*),
 * ShareCount:3, Shared:1, Node:3, VirtualPage:20 (i386) / 52 (x64), so the page address is the block's bits from 12.
 * Resident pages come from mincore over the committed, accessible regions. A buffer too small for every entry gets
 * NumberOfEntries (the count needed), the entries that fit, ReturnLength and STATUS_INFO_LENGTH_MISMATCH, as on
 * Windows. Pages are in address order. */
NTSTATUS tt_vm_working_set(void *buf, SIZE_T len, SIZE_T *ret)
{
    const NTSTATUS LENGTH_MISMATCH = (NTSTATUS)0xC0000004;
    if (len < sizeof(ULONG_PTR)) return LENGTH_MISMATCH;
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(buf, len, &pst)) return pst;
    if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) return pst;
    char *out = (char *)buf + sizeof(ULONG_PTR);
    SIZE_T cap = (len - sizeof(ULONG_PTR)) / sizeof(ULONG_PTR), n = 0;
    const uintptr_t top = tt_max_app_address();
    unsigned char vec[1024];
    MBI m;
    for (uintptr_t at = 0x10000; at < top; ) {
        if (!query((void *)at, &m) || !m.RegionSize) break;
        uintptr_t base = (uintptr_t)m.BaseAddress;
        uintptr_t next = base + m.RegionSize;
        DWORD p = m.Protect & 0xFF;
        ULONG_PTR mm = p == 0x02 ? 1 : p == 0x10 ? 2 : p == 0x20 ? 3 : p == 0x04 ? 4 : p == 0x08 ? 5 : p == 0x40 ? 6 : p == 0x80 ? 7 : 0;
        if (base <= top && m.State == MEM_COMMIT_ && !(m.Protect & 0x100 /* PAGE_GUARD */) && mm) {
            if (m.Protect & 0x400 /* PAGE_WRITECOMBINE */) mm |= 0x18; else if (m.Protect & 0x200 /* PAGE_NOCACHE */) mm |= 0x08;
            const bool check_shared = (m.Type != MEM_PRIVATE_);
            /* Drive the inner walk by remaining pages (never a += 4 MiB, which wraps modulo 2^32 for regions >= 0xFFC00000
             * on i386 LAA processes) and clamp to [base, top]. */
            size_t avail = (size_t)((top - base) / 4096) + 1;
            size_t rem = m.RegionSize / 4096;
            if (rem > avail) rem = avail;
            for (uintptr_t a = base; rem; ) {
                size_t pages = rem < sizeof vec ? rem : sizeof vec;
                if (!ws_record_pages(a, pages, mm, check_shared, vec, out, cap, &n)) return ST_ACCESS_VIOLATION;
                rem -= pages;
                if (!rem) break;
                a += pages * 4096;
            }
        }
        if (next <= at) break;   /* guard against 32-bit wraparound or non-progress */
        at = next;
    }
    if (!tt_poke_copy(buf, &n, sizeof n)) return ST_ACCESS_VIOLATION;
    if (n > cap) return LENGTH_MISMATCH;   /* Win11 26100 leaves *ReturnLength unchanged on STATUS_INFO_LENGTH_MISMATCH */
    SIZE_T need = sizeof(ULONG_PTR) * (n + 1);
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    return 0;
}

/* ================================================================== kernel32 */


static WINAPI TT_NOSP void *tt_MapViewOfFile3(HANDLE h, HANDLE process, void *base, ULONG64 offset, SIZE_T size, ULONG type, ULONG prot, EXT_PARAM *params, ULONG count)
{
    LARGE_INTEGER off; off.QuadPart = (LONGLONG)offset;
    /* a NULL process is the current one (Windows 10.0.26100), as for VirtualAlloc2 */
    NTSTATUS st = nt_map_view_of_section_ex_impl(h, process ? process : (HANDLE)(LONG_PTR)-1, &base, &off, &size, type, prot, params, count, false);
    if (st < 0) { tt_set_last_nt_error(st); return NULL; }   /* STATUS_IMAGE_NOT_AT_BASE / _MACHINE_TYPE_MISMATCH: mapped */
    return base;
}
static WINAPI TT_NOSP void *tt_MapViewOfFile3FromApp(HANDLE h, HANDLE process, void *base, ULONG64 offset, SIZE_T size, ULONG type, ULONG prot, EXT_PARAM *params, ULONG count)
{
    if (prot & 0xF0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }   /* no executable views from apps */
    return tt_MapViewOfFile3(h, process, base, offset, size, type, prot, params, count);
}
static WINAPI void *tt_MapViewOfFileFromApp(HANDLE h, ULONG access, ULONG64 offset, SIZE_T size)
{
    if (access & 0x20) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    API(mv, "kernel32", MapViewOfFileEx, void *(WINAPI *MapViewOfFileEx_t)(HANDLE, DWORD, DWORD, DWORD, SIZE_T, void *));
    return mv(h, access, (DWORD)(offset >> 32), (DWORD)offset, size, NULL);
}
static WINAPI void *tt_MapViewOfFileExNuma(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T size, void *base, DWORD node)
{
    if (!tt_numa_node_ok(node)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    API(mv, "kernel32", MapViewOfFileEx, void *(WINAPI *MapViewOfFileEx_t)(HANDLE, DWORD, DWORD, DWORD, SIZE_T, void *));
    return mv(h, access, hi, lo, size, base);
}
static WINAPI void *tt_MapViewOfFileNuma2(HANDLE h, HANDLE process, ULONG64 offset, void *base, SIZE_T size, ULONG type, ULONG prot, ULONG node)
{
    if (!tt_numa_node_ok(node)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return tt_MapViewOfFile3(h, process, base, offset, size, type, prot, NULL, 0);
}
static HANDLE create_mapping(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, const WCHAR *name, DWORD node)
{
    if (!tt_numa_node_ok(node)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    API(cfm, "kernel32", CreateFileMappingW, HANDLE (WINAPI *CreateFileMappingW_t)(HANDLE, void *, DWORD, DWORD, DWORD, const WCHAR *));
    return cfm(file, sa, prot, hi, lo, name);
}
#define TRACE_MAP(fn, name, access, h) do { \
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj(fn, name, (size_t)-1, access, h, tt_get_last_error(), false, true, __builtin_return_address(0)); \
} while (0)
static WINAPI HANDLE tt_CreateFileMappingNumaW(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, const WCHAR *name, DWORD node)
{ HANDLE h = create_mapping(file, sa, prot, hi, lo, name, node); TRACE_MAP("CreateFileMappingNumaW", name, 0, h); return h; }
static WINAPI HANDLE tt_CreateFileMappingFromApp(HANDLE file, void *sa, ULONG prot, ULONG64 size, const WCHAR *name)
{
    /* Win11 desktop (non-AppContainer) allows executable section protections (PAGE_EXECUTE_*). */
    HANDLE h = create_mapping(file, sa, prot, (DWORD)(size >> 32), (DWORD)size, name, 0);
    TRACE_MAP("CreateFileMappingFromApp", name, 0, h);
    return h;
}
static WINAPI HANDLE tt_CreateFileMapping2(HANDLE file, void *sa, ULONG access, ULONG prot, ULONG attrs, ULONG64 size, const WCHAR *name, EXT_PARAM *params, ULONG count)
{
    ADDR_REQ req;
    NTSTATUS st = ext_params(params, count, &req);
    HANDLE h = NULL;
    if (st || req.Alignment || req.LowestStartingAddress)
        tt_set_last_error((st == ST_ACCESS_VIOLATION || st == (NTSTATUS)0x80000001 || st == ST_DATATYPE_MISALIGNMENT) ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER);
    else h = tt_create_section_mapping(file, sa, prot | attrs, (DWORD)(size >> 32), (DWORD)size, name, access, true);
    TRACE_MAP("CreateFileMapping2", name, access, h);
    return h;
}
static WINAPI __attribute__((noinline)) void *virtual_alloc2_slow_ms(HANDLE process, void *base, SIZE_T size, ULONG type, ULONG prot, EXT_PARAM *params, ULONG count)
{
    NTSTATUS st = nt_allocate_virtual_memory_ex_impl(process ? process : (HANDLE)(LONG_PTR)-1, &base, &size, type, prot, params, count, false);
    if (st) { tt_set_last_nt_error(st); return NULL; }
    return base;
}
static WINAPI __attribute__((noinline, cold)) void *virtual_alloc2_bad_prot_ms(void)
{
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return NULL;
}
static WINAPI TT_NOSP void *tt_VirtualAlloc2(HANDLE process, void *base, SIZE_T size, ULONG type, ULONG prot, EXT_PARAM *params, ULONG count)
{
    if (__builtin_expect(count == 0 && (!process || process == (HANDLE)(LONG_PTR)-1) &&
                         type == MEM_COMMIT_ && base != NULL && size != 0 && size <= 0x10000u &&
                         (prot == 0x04u || prot == 0x40u), 1)) {
        void *r = tt_virtual_commit_fast_ms(base, size, prot, nullptr);
        if (__builtin_expect(r != NULL, 1)) return r;
    }
    return virtual_alloc2_slow_ms(process, base, size, type, prot, params, count);
}
static WINAPI TT_NOSP void *tt_VirtualAlloc2FromApp(HANDLE process, void *base, SIZE_T size, ULONG type, ULONG prot, EXT_PARAM *params, ULONG count)
{
    if (__builtin_expect((prot & 0xF0u) != 0, 0)) return virtual_alloc2_bad_prot_ms();
    return tt_VirtualAlloc2(process, base, size, type, prot, params, count);
}
/* QueryWorkingSet (kernelbase) / K32QueryWorkingSet / psapi: NtQueryVirtualMemory(MemoryWorkingSetInformation) */
static WINAPI BOOL tt_K32QueryWorkingSet(HANDLE process, void *buf, DWORD size)
{
    if (size < sizeof(ULONG_PTR)) { tt_set_last_nt_error((NTSTATUS)0xC0000004u /* STATUS_INFO_LENGTH_MISMATCH */); return FALSE; }
    API(nqvm, "ntdll", NtQueryVirtualMemory, NTSTATUS (WINAPI *NtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *));
    NTSTATUS st = nqvm(process, NULL, 1 /* MemoryWorkingSetInformation */, buf, size, NULL);
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_VirtualLock(void *addr, SIZE_T size)
{
    NTSTATUS st = nt_lock_virtual_memory_impl((HANDLE)(LONG_PTR)-1, &addr, &size, 1, false, __builtin_return_address(0));
    if (st) {
        if (st == (NTSTATUS)0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */) tt_set_last_error((DWORD)st);
        else tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_VirtualUnlock(void *addr, SIZE_T size)
{
    NTSTATUS st = nt_unlock_virtual_memory_impl((HANDLE)(LONG_PTR)-1, &addr, &size, 1, false);
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}

/* ============================================================================
 * Wave 3 VM / AWE / Memory Partitions / PSS VA Bulk / CMF Module syscalls
 * ============================================================================ */
namespace {

constexpr NTSTATUS ST_INVALID_INFO_CLASS_  = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_INFO_LEN_MISMATCH_   = (NTSTATUS)0xC0000004;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_    = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_INSUFFICIENT_RES_    = (NTSTATUS)0xC000009A;

constexpr int PART_OBJ_KIND = 0x4D505254; /* 'MPRT' */
constexpr DWORD PART_QUERY_ACCESS  = 0x0001u;
constexpr DWORD PART_MODIFY_ACCESS = 0x0002u;
constexpr DWORD PART_ALL_ACCESS    = 0x000F0003u;

DWORD map_part_access(DWORD access)
{
    DWORD r = access & PART_ALL_ACCESS;
    if (access & 0x10000000u /* GENERIC_ALL */)     r |= PART_ALL_ACCESS;
    if (access & 0x80000000u /* GENERIC_READ */)    r |= 0x00020000u | PART_QUERY_ACCESS;
    if (access & 0x40000000u /* GENERIC_WRITE */)   r |= 0x00020000u | PART_MODIFY_ACCESS;
    if (access & 0x20000000u /* GENERIC_EXECUTE */) r |= 0x00020000u;
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) r |= PART_ALL_ACCESS;
    return r ? r : 0x00800000u; /* tracked zero-rights handle */
}

struct mem_partition_obj {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ULONG id = 0;
    ULONG attributes = 0;
    std::u16string name;
    tt_object *owner = nullptr;
    ~mem_partition_obj() { pthread_mutex_destroy(&lock); }
};

pthread_mutex_t g_part_lock = PTHREAD_MUTEX_INITIALIZER;
ULONG g_next_part_id = 1;
struct named_part_entry { std::u16string name; tt_object *obj; };
std::vector<named_part_entry> *g_named_parts = nullptr;
WINAPI __attribute__((noinline, cold)) std::vector<named_part_entry> *named_parts_init()
{
    alignas(std::vector<named_part_entry>) static unsigned char buf[sizeof(std::vector<named_part_entry>)];
    static auto *v = new (buf) std::vector<named_part_entry>();
    __atomic_store_n(&g_named_parts, v, __ATOMIC_RELEASE);
    return v;
}
inline std::vector<named_part_entry> &named_parts()
{
    auto *v = __atomic_load_n(&g_named_parts, __ATOMIC_ACQUIRE);
    return __builtin_expect(v != nullptr, 1) ? *v : *named_parts_init();
}
std::u16string part_norm_name(const std::u16string &s, bool ci)
{
    if (!ci) return s;
    std::u16string out = s;
    for (char16_t &c : out) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    return out;
}
void part_last_close(void *p)
{
    mem_partition_obj *mp = (mem_partition_obj *)p;
    if (!mp || !mp->owner) return;
    tt_object *drop = nullptr;
    {
        tt::SysvScopedLock lk(g_part_lock);
        if (!tt_object_is_permanent(mp->owner) && __atomic_load_n(&mp->owner->handles, __ATOMIC_ACQUIRE) <= 0) {
            auto &v = named_parts();
            for (size_t i = 0; i < v.size(); ++i) {
                if (v[i].obj == mp->owner) {
                    drop = v[i].obj;
                    if (i + 1 < v.size()) v[i] = std::move(v.back());
                    v.pop_back();
                    break;
                }
            }
        }
    }
    if (drop) tt_object_release(drop);
}
void part_destroy(void *p)
{
    delete (mem_partition_obj *)p;
}
/* an open of an existing partition: its descriptor (or default Medium-IL MIC when unlabeled) must give the rights asked for */
NTSTATUS part_sd_allows(tt_object *o, DWORD access, DWORD *rights)
{
    if (!access || (access & ~0xF30F0003u)) return ST_ACCESS_DENIED;
    DWORD granted = 0;
    if (DWORD err = tt_object_access_check(o, access, false, &granted))
        return err == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) {
        granted &= PART_ALL_ACCESS | 0x01000000u;
        *rights = granted ? granted : 0x00800000u;
    }
    return ST_SUCCESS;
}
tt_object *g_sys_part = nullptr;
WINAPI __attribute__((noinline, cold)) tt_object *get_system_partition_init()
{
    static tt_object *sys_part = []() -> tt_object * {
        tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
        if (!o) return nullptr;
        mem_partition_obj *mp = new (std::nothrow) mem_partition_obj();
        if (!mp) { tt_object_release(o); return nullptr; }
        mp->id = 0;
        mp->name = u"\\KernelObjects\\MemoryPartition0";
        o->u.custom.kind = PART_OBJ_KIND;
        o->u.custom.data = mp;
        o->u.custom.destroy = part_destroy;
        return o;
    }();
    if (sys_part) __atomic_store_n(&g_sys_part, sys_part, __ATOMIC_RELEASE);
    return sys_part;
}
inline tt_object *get_system_partition()
{
    tt_object *p = __atomic_load_n(&g_sys_part, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? p : get_system_partition_init();
}
NTSTATUS part_ref(HANDLE h, DWORD want_right, tt::Ref &out_ref, mem_partition_obj **mp_out)
{
    if (is_pseudo_handle(h, true)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref r = tt_ref_rights(h, 0, &acc);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != PART_OBJ_KIND || !r->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && want_right && !(acc & want_right)) return ST_ACCESS_DENIED;
    *mp_out = (mem_partition_obj *)r->u.custom.data;
    out_ref = std::move(r);
    return ST_SUCCESS;
}

struct MEMORY_PARTITION_CONFIGURATION_INFORMATION_ {
    ULONG Flags;
    ULONG NumaNode;
    ULONG Channel;
    ULONG NumberOfNumaNodes;
    SIZE_T ResidentAvailablePages;
    SIZE_T CommittedPages;
    SIZE_T CommitLimit;
    SIZE_T PeakCommitment;
    SIZE_T TotalNumberOfPages;
    SIZE_T AvailablePages;
    SIZE_T ZeroPages;
    SIZE_T FreePages;
    SIZE_T StandbyPages;
    SIZE_T StandbyPageCountByPriority[8];
    SIZE_T RepurposedPagesByPriority[8];
    SIZE_T MaximumCommitLimit;
    SIZE_T DonatedPagesToPartitions;
    ULONG PartitionId;
};
static_assert(sizeof(MEMORY_PARTITION_CONFIGURATION_INFORMATION_) == (TT_64 ? 240 : 128),
              "MEMORY_PARTITION_CONFIGURATION_INFORMATION ABI size");
static_assert(offsetof(MEMORY_PARTITION_CONFIGURATION_INFORMATION_, ResidentAvailablePages) == 16,
              "MPCI::ResidentAvailablePages offset");
static_assert(offsetof(MEMORY_PARTITION_CONFIGURATION_INFORMATION_, StandbyPageCountByPriority) == (TT_64 ? 88 : 52),
              "MPCI::StandbyPageCountByPriority offset");

struct NTPSS_MEMORY_BULK_INFORMATION_ {
    ULONG QueryFlags;
    ULONG NumberOfEntries;
    void *NextValidAddress;
};
static_assert(sizeof(NTPSS_MEMORY_BULK_INFORMATION_) == (TT_64 ? 16 : 12), "NTPSS_MEMORY_BULK_INFORMATION ABI size");
static_assert(offsetof(NTPSS_MEMORY_BULK_INFORMATION_, NextValidAddress) == 8, "NTPSS_MEMORY_BULK_INFORMATION::NextValidAddress");

/* Unified memfd-backed AWE physical page pool (shared by ntdll Nt* and kernelbase Win32 wrappers). */
pthread_mutex_t g_awe_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_awe_cv = PTHREAD_COND_INITIALIZER;
uint32_t g_awe_waiters = 0;
int g_awe_fd = -1;
uint64_t g_awe_reserved_pages = 0;
struct awe_pfn_info { uint64_t slot; uint32_t busy; };
struct awe_va_entry { ULONG_PTR pfn; uint64_t gen; };
struct awe_busy_range { uintptr_t lo, hi; uint64_t owner; };
struct AweTables {
    std::vector<uint64_t> free_slots;
    std::unordered_map<ULONG_PTR, awe_pfn_info> pfn_to_slot;
    std::map<uintptr_t, awe_va_entry> va_to_pfn;
    std::unordered_map<ULONG_PTR, std::vector<uintptr_t>> pfn_to_vas;
    std::vector<awe_busy_range> busy_ranges;
};
AweTables *g_awe_tables = nullptr;
WINAPI __attribute__((noinline, cold)) AweTables *awe_tables_init()
{
    alignas(AweTables) static unsigned char buf[sizeof(AweTables)];
    static AweTables *t = new (buf) AweTables();
    __atomic_store_n(&g_awe_tables, t, __ATOMIC_RELEASE);
    return t;
}
inline AweTables &awe_tables()
{
    AweTables *t = __atomic_load_n(&g_awe_tables, __ATOMIC_ACQUIRE);
    return __builtin_expect(t != nullptr, 1) ? *t : *awe_tables_init();
}
inline std::vector<uint64_t> &awe_free_slots() { return awe_tables().free_slots; }
inline std::unordered_map<ULONG_PTR, awe_pfn_info> &awe_pfn_to_slot() { return awe_tables().pfn_to_slot; }
inline std::map<uintptr_t, awe_va_entry> &awe_va_to_pfn() { return awe_tables().va_to_pfn; }
inline std::unordered_map<ULONG_PTR, std::vector<uintptr_t>> &awe_pfn_to_vas() { return awe_tables().pfn_to_vas; }
inline std::vector<awe_busy_range> &awe_busy_ranges() { return awe_tables().busy_ranges; }
size_t g_awe_active = 0;   /* atomic: awe_va_to_pfn().size() + awe_busy_ranges().size() */
inline void awe_sync_active_locked()
{
    __atomic_store_n(&g_awe_active, awe_va_to_pfn().size() + awe_busy_ranges().size(), __ATOMIC_RELEASE);
}
void awe_zero_slots(int fd, uint64_t *slots, size_t n)
{
    if (fd < 0 || !n) return;
    std::sort(slots, slots + n);
    static const uint8_t zeros[65536] = {};
    for (size_t i = 0; i < n; ) {
        uint64_t s0 = slots[i];
        size_t j = i + 1;
        while (j < n && slots[j] == s0 + (j - i)) j++;
        uint64_t poff = s0 * 4096ull;
        uint64_t prem = (uint64_t)(j - i) * 4096ull;
        bool punched = true;
        while (prem > 0) {
            uint64_t chunk = prem > (128ull << 20) ? (128ull << 20) : prem;
            int r;
            do { r = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)poff, (off_t)chunk); }
            while (r < 0 && errno == EINTR);
            if (r < 0) { punched = false; break; }
            poff += chunk;
            prem -= chunk;
        }
        if (!punched) {
            while (prem > 0) {
                size_t chunk = prem > sizeof(zeros) ? sizeof(zeros) : (size_t)prem;
                (void)tt_pwrite_all(fd, zeros, chunk, poff);
                poff += chunk;
                prem -= chunk;
            }
        }
        i = j;
    }
}
uint64_t g_awe_busy_owner = 0;
ULONG_PTR g_awe_next_pfn = 0x1000;

template <typename T> struct awe_buf {
    T *p = nullptr;
    bool alloc(size_t n) {
        size_t bytes = 0;
        if (!n) return true;
        if (!tt::checked_mul(n, sizeof(T), &bytes)) return false;
        p = (T *)malloc(bytes);
        return p != nullptr;
    }
    bool zalloc(size_t n) {
        size_t bytes = 0;
        if (!n) return true;
        if (!tt::checked_mul(n, sizeof(T), &bytes)) return false;
        p = (T *)calloc(n, sizeof(T));
        return p != nullptr;
    }
    ~awe_buf() { free(p); }
};

void awe_p2v_remove_va_locked(ULONG_PTR pfn, uintptr_t va)
{
    auto &p2v = awe_pfn_to_vas();
    auto pit = p2v.find(pfn);
    if (pit == p2v.end()) return;
    auto &vec = pit->second;
    for (size_t i = 0; i < vec.size(); i++) {
        if (vec[i] == va) {
            vec[i] = vec.back();
            vec.pop_back();
            break;
        }
    }
    if (vec.empty()) p2v.erase(pit);
}
void awe_va_unbind_locked(uintptr_t va)
{
    auto &v2p = awe_va_to_pfn();
    auto it = v2p.find(va);
    if (it == v2p.end()) return;
    ULONG_PTR pfn = it->second.pfn;
    v2p.erase(it);
    awe_p2v_remove_va_locked(pfn, va);
    awe_sync_active_locked();
}
bool awe_va_bind_locked(uintptr_t va, ULONG_PTR pfn, uint64_t gen)
{
    auto &v2p = awe_va_to_pfn();
    auto &p2v = awe_pfn_to_vas();
    auto it = v2p.find(va);
    if (it != v2p.end() && it->second.pfn == pfn) {
        it->second.gen = gen;
        return true;
    }
    auto pit = p2v.find(pfn);
    std::vector<uintptr_t> new_vas;
    if (pit != p2v.end()) {
        if (!tt::try_vec_grow(pit->second, pit->second.size() + 1)) return false;
    } else {
        if (!tt::try_vec_grow(new_vas, 1)) return false;
        new_vas.push_back(va);
    }
    size_t need = 0, p2v_need = 0;
    if (it == v2p.end()) need = sizeof(std::pair<const uintptr_t, awe_va_entry>) + 64u;
    if (pit == p2v.end() &&
        (!tt::hash_insert_probe_bytes(p2v, &p2v_need) || __builtin_add_overflow(need, p2v_need, &need)))
        return false;
    if (need && !tt::try_alloc_probe(need)) return false;
    if (it != v2p.end()) {
        awe_p2v_remove_va_locked(it->second.pfn, va);
        it->second = { pfn, gen };
    } else {
        v2p[va] = { pfn, gen };
        awe_sync_active_locked();
    }
    if (pit != p2v.end()) pit->second.push_back(va);
    else p2v.emplace(pfn, std::move(new_vas));
    return true;
}
bool awe_busy_overlaps_locked(uintptr_t lo, uintptr_t hi)
{
    for (const auto &r : awe_busy_ranges())
        if (r.lo < hi && lo < r.hi) return true;
    return false;
}
bool awe_busy_overlaps_any_locked(const std::vector<std::pair<uintptr_t, uintptr_t>> &ivs)
{
    for (const auto &iv : ivs)
        if (awe_busy_overlaps_locked(iv.first, iv.second)) return true;
    return false;
}
uint64_t awe_busy_add_one_locked(uintptr_t lo, uintptr_t hi)
{
    auto &br = awe_busy_ranges();
    if (!tt::try_vec_grow(br, br.size() + 1)) return 0;
    if (!++g_awe_busy_owner) ++g_awe_busy_owner;
    br.push_back({ lo, hi, g_awe_busy_owner });
    awe_sync_active_locked();
    return g_awe_busy_owner;
}
uint64_t awe_busy_add_many_locked(const std::vector<std::pair<uintptr_t, uintptr_t>> &ivs)
{
    if (ivs.empty()) return 0;
    auto &br = awe_busy_ranges();
    if (!tt::try_vec_grow(br, br.size() + ivs.size())) return 0;
    if (!++g_awe_busy_owner) ++g_awe_busy_owner;
    uint64_t owner = g_awe_busy_owner;
    for (const auto &iv : ivs) br.push_back({ iv.first, iv.second, owner });
    awe_sync_active_locked();
    return owner;
}
void awe_busy_remove_locked(uint64_t owner)
{
    if (owner) {
        auto &br = awe_busy_ranges();
        for (size_t i = 0; i < br.size(); ) {
            if (br[i].owner == owner) { br[i] = br.back(); br.pop_back(); }
            else i++;
        }
        awe_sync_active_locked();
    }
    if (g_awe_waiters) pthread_cond_broadcast(&g_awe_cv);
}
void awe_wait_unwind(void *p)   /* at_end=true: PlainLock-only, zero heap/container mutation */
{
    if (!p) return;
    tt::PlainLock lk(g_awe_lock);
    if (g_awe_waiters) g_awe_waiters--;
}
/* Declares at_end=true UnwindUndo BEFORE ScopedLock so unwind drops g_awe_lock first, and
 * thread termination while parked in pthread_cond_wait cleanly decrements g_awe_waiters. */
struct AweWaitGuard {
    tt::UnwindUndo undo;
    tt::SysvScopedLock lk;
    __attribute__((always_inline)) AweWaitGuard() : undo(nullptr, awe_wait_unwind, /*at_end=*/true), lk(g_awe_lock) {}
    __attribute__((always_inline)) ~AweWaitGuard() {}
    void wait()
    {
        g_awe_waiters++;
        undo.held((void *)1);
        tt_cond_wait_look(&g_awe_cv, &g_awe_lock);
        g_awe_waiters--;
        undo.held(nullptr);
    }
};
void awe_coalesce_vas(const uintptr_t *sorted_vas, size_t n, std::vector<std::pair<uintptr_t, uintptr_t>> &out)
{
    out.clear();
    if (!n) return;
    uintptr_t lo = sorted_vas[0], hi = lo + 4096u;
    for (size_t i = 1; i < n; i++) {
        uintptr_t a = sorted_vas[i];
        if (a <= hi) {
            if (a + 4096u > hi) hi = a + 4096u;
        } else {
            if (!tt::try_vec_grow(out, out.size() + 1u)) return;
            out.push_back({ lo, hi });
            lo = a;
            hi = a + 4096u;
        }
    }
    if (tt::try_vec_grow(out, out.size() + 1u))
        out.push_back({ lo, hi });
}
template <class M>
static bool awe_try_hash_reserve(M &m, size_t add) noexcept
{
    if (!add) return true;
    size_t need_sz = 0, node_bytes = 0, total = 0;
    if (__builtin_add_overflow(m.size(), add, &need_sz) ||
        __builtin_mul_overflow(add, sizeof(typename M::value_type) + 64u, &node_bytes))
        return false;
    total = node_bytes;
    if (need_sz >= m.bucket_count()) {
        size_t bc = m.bucket_count() < 16u ? 16u : m.bucket_count();
        while (bc <= need_sz) {
            if (bc > SIZE_MAX / 2u) return false;
            bc *= 2u;
        }
        size_t rb = 0;
        if (__builtin_mul_overflow(bc, (size_t)(3u * sizeof(void *)), &rb) ||
            __builtin_add_overflow(total, rb, &total))
            return false;
    }
    if (!tt::try_alloc_probe(total)) return false;
    if (need_sz >= m.bucket_count()) m.reserve(need_sz);
    return true;
}
int awe_ensure_fd_only_locked()
{
    if (g_awe_fd < 0)
        g_awe_fd = (int)syscall(SYS_memfd_create, "titania_awe", 1u /* MFD_CLOEXEC */);
    return g_awe_fd;
}

struct AweGrowTok {
    uint64_t *taken = nullptr;
    size_t have = 0;
    uint64_t grow_from = 0;
    uint64_t grow_to = 0;
    int fd = -1;
    AweGrowTok *next_retired = nullptr;
};
AweGrowTok *g_awe_retired_grows = nullptr;
void awe_drain_retired_grows();
TT_RETIRE_DRAIN_HOOK(g_awe_grow_drain_hook, awe_drain_retired_grows)
void awe_grow_push_retired_list(AweGrowTok *list)
{
    if (!list) return;
    AweGrowTok *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    AweGrowTok *h = __atomic_load_n(&g_awe_retired_grows, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_awe_retired_grows, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_awe_grow_drain_hook);
}
void awe_grow_retire_at_end(void *p)
{
    auto *tok = static_cast<AweGrowTok *>(p);
    if (!tok) return;
    tok->next_retired = nullptr;
    awe_grow_push_retired_list(tok);
}
void awe_drain_retired_grows()
{
    if (__builtin_expect(!__atomic_load_n(&g_awe_retired_grows, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_awe_grow_drain_hook);
        return;
    }
    tt::UnwindUndo rest_u(nullptr, [](void *p) { awe_grow_push_retired_list(static_cast<AweGrowTok *>(p)); }, /*at_end=*/true);
    AweGrowTok *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_awe_retired_grows, (AweGrowTok *)nullptr, __ATOMIC_ACQ_REL);
        rest_u.held(list);
    }
    while (list) {
        AweGrowTok *tok = list;
        {
            tt::NoStop ns;
            list = tok->next_retired;
            tok->next_retired = nullptr;
            rest_u.held(list);
        }
        if (tok->fd >= 0 && tok->grow_to > tok->grow_from) {
            uint64_t old_bytes = tok->grow_from * 4096ull;
            uint64_t new_bytes = tok->grow_to * 4096ull;
            int r;
            do { r = fallocate(tok->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                               (off_t)old_bytes, (off_t)(new_bytes - old_bytes)); }
            while (r < 0 && errno == EINTR);
        }
        {
            tt::SysvScopedLock lk(g_awe_lock);
            auto &slots = awe_free_slots();
            if (tok->have && tt::try_vec_grow(slots, slots.size() + tok->have))
                slots.insert(slots.end(), tok->taken, tok->taken + tok->have);
            if (g_awe_reserved_pages == tok->grow_to) g_awe_reserved_pages = tok->grow_from;
        }
        free(tok->taken);
        delete tok;
    }
    rest_u.end();
}

NTSTATUS awe_alloc_probed(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR want, ULONG_PTR *pfn_array)
{
    if (NTSTATUS st = process_status(process)) return st;
    if (want == 0) return ST_SUCCESS;
    awe_drain_retired_grows();

    ULONG_PTR stack_pfns[64];
    awe_buf<ULONG_PTR> heap_pfns;
    ULONG_PTR *staged = stack_pfns;
    if (want > 64) {
        if (!heap_pfns.alloc((size_t)want)) {
            ULONG_PTR z = 0;
            if (!tt_poke_copy(num_pages, &z, sizeof z)) return ST_ACCESS_VIOLATION;
            return ST_NO_MEMORY;
        }
        staged = heap_pfns.p;
    }

    ULONG_PTR allocated = 0;
    bool no_mem = false;
    bool need_grow = false;
    {
        tt::SysvScopedLock lk(g_awe_lock);
        int awe_fd = awe_ensure_fd_only_locked();
        auto &p2s = awe_pfn_to_slot();
        auto &slots = awe_free_slots();
        if (awe_fd < 0) {
            no_mem = true;
        } else if (slots.size() >= (size_t)want) {
            if (!awe_try_hash_reserve(p2s, (size_t)want)) {
                no_mem = true;
            } else {
                for (ULONG_PTR i = 0; i < want; i++) {
                    uint64_t slot = slots.back();
                    slots.pop_back();
                    ULONG_PTR pfn = g_awe_next_pfn++;
                    while (pfn == 0 || p2s.count(pfn)) pfn = g_awe_next_pfn++;
                    p2s[pfn] = { slot, 0u };
                    staged[allocated++] = pfn;
                }
            }
        } else {
            need_grow = true;
        }
    }
    if (need_grow) {
        AweGrowTok *tok = new (std::nothrow) AweGrowTok();
        if (!tok) {
            no_mem = true;
        } else {
            size_t taken_bytes = 0;
            if (!tt::checked_mul((size_t)want, sizeof(uint64_t), &taken_bytes) ||
                !(tok->taken = (uint64_t *)malloc(taken_bytes))) {
                delete tok;
                tok = nullptr;
                no_mem = true;
            }
        }
        uint64_t deficit = 0;
        tt::UnwindUndo grow_undo(nullptr, awe_grow_retire_at_end, /*at_end=*/true);
        if (tok) {
            tt::SysvScopedLock lk(g_awe_lock);
            int awe_fd = awe_ensure_fd_only_locked();
            auto &p2s = awe_pfn_to_slot();
            auto &slots = awe_free_slots();
            if (awe_fd < 0) {
                no_mem = true;
            } else if (slots.size() >= (size_t)want) {
                if (!awe_try_hash_reserve(p2s, (size_t)want)) {
                    no_mem = true;
                } else {
                    for (ULONG_PTR i = 0; i < want; i++) {
                        uint64_t slot = slots.back();
                        slots.pop_back();
                        ULONG_PTR pfn = g_awe_next_pfn++;
                        while (pfn == 0 || p2s.count(pfn)) pfn = g_awe_next_pfn++;
                        p2s[pfn] = { slot, 0u };
                        staged[allocated++] = pfn;
                    }
                }
            } else {
                size_t have = slots.size();
                deficit = (uint64_t)want - (uint64_t)have;
                uint64_t new_cap = 0;
                if (!tt::checked_add(g_awe_reserved_pages, deficit, &new_cap)) {
                    no_mem = true;
                } else {
                    if (g_awe_reserved_pages < 1024ull && new_cap < 1024ull) {
                        uint64_t d = g_awe_reserved_pages ? g_awe_reserved_pages * 2ull : 64ull;
                        if (d > new_cap) new_cap = d;
                    }
                    uint64_t old_bytes = 0, new_bytes = 0;
                    if (!tt::checked_mul(g_awe_reserved_pages, 4096ull, &old_bytes) ||
                        !tt::checked_mul(new_cap, 4096ull, &new_bytes) ||
                        new_bytes > (uint64_t)INT64_MAX ||
                        (new_cap - g_awe_reserved_pages) > SIZE_MAX / sizeof(uint64_t)) {
                        no_mem = true;
                    } else {
                        for (size_t i = 0; i < have; i++) {
                            tok->taken[i] = slots.back();
                            slots.pop_back();
                        }
                        tok->have = have;
                        tok->grow_from = g_awe_reserved_pages;
                        tok->grow_to = new_cap;
                        tok->fd = awe_fd;
                        g_awe_reserved_pages = new_cap;
                        grow_undo.held(tok);
                    }
                }
            }
        }
        if (tok && !no_mem && deficit > 0) {
            /* Grow/commit tmpfs backing pages off g_awe_lock & off tt_nosuspend so concurrent AWE ops and SuspendThread never stall. */
            uint64_t old_bytes = tok->grow_from * 4096ull;
            uint64_t new_bytes = tok->grow_to * 4096ull;
            if (tt_file_grow(tok->fd, old_bytes, new_bytes)) {
                int r;
                do { r = fallocate(tok->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                                   (off_t)old_bytes, (off_t)(new_bytes - old_bytes)); }
                while (r < 0 && errno == EINTR);
                {
                    tt::SysvScopedLock lk(g_awe_lock);
                    auto &slots = awe_free_slots();
                    if (tok->have && tt::try_vec_grow(slots, slots.size() + tok->have))
                        slots.insert(slots.end(), tok->taken, tok->taken + tok->have);
                    if (g_awe_reserved_pages == tok->grow_to) g_awe_reserved_pages = tok->grow_from;
                    grow_undo.end();
                }
                no_mem = true;
            } else {
                tt::SysvScopedLock lk(g_awe_lock);
                auto &p2s = awe_pfn_to_slot();
                auto &slots = awe_free_slots();
                size_t extra_free = (size_t)(tok->grow_to - (tok->grow_from + deficit));
                size_t total_add = 0;
                if ((extra_free && !tt::try_vec_grow(slots, slots.size() + extra_free)) ||
                    __builtin_add_overflow(tok->have, (size_t)deficit, &total_add) ||
                    !awe_try_hash_reserve(p2s, total_add)) {
                    if (tok->have && tt::try_vec_grow(slots, slots.size() + tok->have))
                        slots.insert(slots.end(), tok->taken, tok->taken + tok->have);
                    if (g_awe_reserved_pages == tok->grow_to) g_awe_reserved_pages = tok->grow_from;
                    grow_undo.end();
                    no_mem = true;
                } else {
                    auto assign_slot = [&](uint64_t slot) {
                        ULONG_PTR pfn = g_awe_next_pfn++;
                        while (pfn == 0 || p2s.count(pfn)) pfn = g_awe_next_pfn++;
                        p2s[pfn] = { slot, 0u };
                        staged[allocated++] = pfn;
                    };
                    for (size_t i = 0; i < tok->have; i++) assign_slot(tok->taken[i]);
                    for (uint64_t s = tok->grow_from; s < tok->grow_from + deficit; s++) assign_slot(s);
                    for (uint64_t s = tok->grow_from + deficit; s < tok->grow_to; s++) slots.push_back(s);
                    grow_undo.end();
                }
            }
        }
        grow_undo.end();
        if (tok) {
            free(tok->taken);
            delete tok;
        }
    }
    if (no_mem) {
        ULONG_PTR z = 0;
        if (!tt_poke_copy(num_pages, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        return ST_NO_MEMORY;
    }
    if ((allocated && !tt_poke_copy(pfn_array, staged, (size_t)allocated * sizeof(ULONG_PTR))) ||
        !tt_poke_copy(num_pages, &allocated, sizeof allocated)) {
        std::vector<tt_awe_map_op> unmap_ops;
        std::vector<uintptr_t> unmap_vas;
        std::vector<std::pair<uintptr_t, uintptr_t>> ivs;
        std::vector<uint64_t> ret_slots;
        (void)tt::try_vec_grow(ret_slots, (size_t)allocated);
        uint64_t owner = 0;
        int rb_fd = -1;
        {
            AweWaitGuard wg;
            auto &p2s = awe_pfn_to_slot();
            auto &v2p = awe_va_to_pfn();
            auto &p2v = awe_pfn_to_vas();
            for (;;) {
                bool conflict = false;
                for (ULONG_PTR i = 0; i < allocated; i++) {
                    auto it = p2s.find(staged[i]);
                    if (it == p2s.end()) continue;
                    if (it->second.busy) { conflict = true; break; }
                    auto vit = p2v.find(staged[i]);
                    if (vit != p2v.end()) {
                        for (uintptr_t va : vit->second)
                            if (awe_busy_overlaps_locked(va, va + 4096u)) { conflict = true; break; }
                        if (conflict) break;
                    }
                }
                if (conflict) {
                    if (tt_process_only_exiter()) return ST_ACCESS_VIOLATION;
                    wg.wait();
                    continue;
                }
                for (ULONG_PTR i = 0; i < allocated; i++) {
                    auto it = p2s.find(staged[i]);
                    if (it == p2s.end()) continue;
                    auto vit = p2v.find(staged[i]);
                    if (vit != p2v.end()) {
                        for (uintptr_t va : vit->second) {
                            v2p.erase(va);
                            if (tt::try_vec_grow(unmap_vas, unmap_vas.size() + 1u))
                                unmap_vas.push_back(va);
                        }
                        p2v.erase(vit);
                    }
                    if (tt::try_vec_grow(ret_slots, ret_slots.size() + 1u))
                        ret_slots.push_back(it->second.slot);
                    p2s.erase(it);
                }
                rb_fd = g_awe_fd;
                if (!unmap_vas.empty()) {
                    std::sort(unmap_vas.begin(), unmap_vas.end());
                    if (tt::try_vec_grow(unmap_ops, unmap_vas.size())) {
                        for (uintptr_t va : unmap_vas)
                            unmap_ops.push_back({ (void *)va, 4096u, -1, 0, -1, 0 });
                    }
                    awe_coalesce_vas(unmap_vas.data(), unmap_vas.size(), ivs);
                    owner = awe_busy_add_many_locked(ivs);
                    tt_nosuspend_enter();   /* protect VA busy pin across unlocked unmap */
                } else {
                    awe_sync_active_locked();
                    auto &slots = awe_free_slots();
                    if (tt::try_vec_grow(slots, slots.size() + ret_slots.size()))
                        slots.insert(slots.end(), ret_slots.begin(), ret_slots.end());
                }
                break;
            }
        }
        if (!unmap_vas.empty()) {
            if (!unmap_ops.empty()) {
                (void)tt_vm_awe_remap_locked(nullptr, 0, unmap_ops.data(), unmap_ops.size(), true);
            } else {
                for (uintptr_t va : unmap_vas) {
                    tt_awe_map_op op = { (void *)va, 4096u, -1, 0, -1, 0 };
                    (void)tt_vm_awe_remap_locked(nullptr, 0, &op, 1, true);
                }
            }
            {
                tt::SysvScopedLock lk(g_awe_lock);
                if (owner) awe_busy_remove_locked(owner);
                tt_nosuspend_leave();
            }
            /* Punch/zero rolled-back slots off tt_nosuspend so fresh allocations never see stale bytes. */
            awe_zero_slots(rb_fd, ret_slots.data(), ret_slots.size());
            tt::SysvScopedLock lk(g_awe_lock);
            auto &slots = awe_free_slots();
            if (tt::try_vec_grow(slots, slots.size() + ret_slots.size()))
                slots.insert(slots.end(), ret_slots.begin(), ret_slots.end());
        }
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

NTSTATUS awe_alloc_core(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(num_pages, sizeof *num_pages, &pst)) return pst;
    ULONG_PTR want = 0;
    if (!tt_peek_copy(&want, num_pages, sizeof want)) return ST_ACCESS_VIOLATION;
    if (want > 0) {
        size_t bytes = 0;
        if (!pfn_array || !tt::checked_mul((size_t)want, sizeof(ULONG_PTR), &bytes))
            return ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(pfn_array, bytes, &pst)) return pst;
    }
    return awe_alloc_probed(process, num_pages, want, pfn_array);
}

} // namespace

static WINAPI NTSTATUS tt_NtAllocateUserPhysicalPages(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array)
{
    return awe_alloc_core(process, num_pages, pfn_array);
}

static WINAPI NTSTATUS tt_NtAllocateUserPhysicalPagesEx(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array,
                                                        const EXT_PARAM *params, ULONG param_count)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(num_pages, sizeof *num_pages, &pst)) return pst;
    ULONG_PTR want = 0;
    if (!tt_peek_copy(&want, num_pages, sizeof want)) return ST_ACCESS_VIOLATION;
    if (want > 0) {
        size_t bytes = 0;
        if (!pfn_array || !tt::checked_mul((size_t)want, sizeof(ULONG_PTR), &bytes))
            return ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(pfn_array, bytes, &pst)) return pst;
    }
    if (param_count) {
        size_t pbytes = 0;
        if (!params) return ST_INVALID_PARAMETER;
        if ((uintptr_t)params & 7) return ST_DATATYPE_MISALIGNMENT;
        if (!tt::checked_mul((size_t)param_count, sizeof(EXT_PARAM), &pbytes))
            return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(params, pbytes, &pst)) return pst;
        unsigned seen = 0;
        for (ULONG i = 0; i < param_count; i++) {
            EXT_PARAM ep;
            if (!tt_peek_copy(&ep, params + i, sizeof ep)) return ST_ACCESS_VIOLATION;
            if (ep.Type & ~0xFFULL) return ST_INVALID_PARAMETER;
            unsigned type = (unsigned)(ep.Type & 0xFFu);
            if (type < 32) {
                if ((seen >> type) & 1u) return ST_INVALID_PARAMETER;
                seen |= 1u << type;
            }
            if (type == 2 /* MemExtendedParameterNumaNode */) {
                if (ep.ULong != 0 && ep.ULong != 0xFFFFFFFFu) return ST_INVALID_PARAMETER;
            } else if (type == 3 /* MemExtendedParameterPartitionHandle */) {
                tt::Ref pref;
                mem_partition_obj *mp = nullptr;
                if (NTSTATUS perr = part_ref(ep.Handle, PART_MODIFY_ACCESS, pref, &mp)) return perr;
            } else if (type == 5 /* MemExtendedParameterAttributeFlags */) {
                if (ep.ULong64) return ST_NOT_SUPPORTED;
            } else {
                return ST_INVALID_PARAMETER;
            }
        }
    }
    return awe_alloc_probed(process, num_pages, want, pfn_array);
}

static WINAPI NTSTATUS tt_NtFreeUserPhysicalPages(HANDLE process, ULONG_PTR *num_pages, const ULONG_PTR *pfn_array)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(num_pages, sizeof *num_pages, &pst)) return pst;
    ULONG_PTR count = 0;
    if (!tt_peek_copy(&count, num_pages, sizeof count)) return ST_ACCESS_VIOLATION;
    size_t bytes = 0;
    if (count > 0) {
        if (!pfn_array || !tt::checked_mul((size_t)count, sizeof(ULONG_PTR), &bytes))
            return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(pfn_array, bytes, &pst)) return pst;
    }
    if (NTSTATUS st = process_status(process)) return st;
    if (count == 0) return ST_SUCCESS;
    bool too_many = false;
    {
        tt::SysvScopedLock lk(g_awe_lock);
        too_many = (size_t)count > awe_pfn_to_slot().size();
    }
    if (too_many) {
        ULONG_PTR z = 0;
        if (!tt_poke_copy(num_pages, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        return ST_INVALID_PARAMETER;
    }

    awe_buf<ULONG_PTR> pfns;
    if (!pfns.alloc((size_t)count)) return ST_NO_MEMORY;
    if (!tt_peek_copy(pfns.p, pfn_array, bytes)) return ST_ACCESS_VIOLATION;

    std::sort(pfns.p, pfns.p + (size_t)count);
    bool bad = false;
    for (size_t i = 1; i < (size_t)count; i++) {
        if (pfns.p[i] == pfns.p[i - 1]) { bad = true; break; }
    }

    ULONG_PTR freed = 0;
    awe_buf<uint64_t> freed_slots;
    awe_buf<tt_awe_map_op> unmap_ops;
    size_t freed_n = 0, unmap_n = 0;
    uint64_t busy_owner = 0;
    int awe_fd = -1;
    if (!bad) {
        std::vector<uintptr_t> unmap_vas;
        std::vector<std::pair<uintptr_t, uintptr_t>> ivs;
        AweWaitGuard wg;
        auto &p2s = awe_pfn_to_slot();
        auto &v2p = awe_va_to_pfn();
        auto &p2v = awe_pfn_to_vas();

        for (;;) {
            if ((size_t)count > p2s.size()) { bad = true; break; }
            bool conflict = false;
            unmap_n = 0;
            for (size_t i = 0; i < (size_t)count; i++) {
                auto it = p2s.find(pfns.p[i]);
                if (it == p2s.end()) { bad = true; break; }
                if (it->second.busy) { conflict = true; break; }
                auto vit = p2v.find(pfns.p[i]);
                if (vit != p2v.end()) {
                    unmap_n += vit->second.size();
                    for (uintptr_t va : vit->second)
                        if (awe_busy_overlaps_locked(va, va + 4096u)) { conflict = true; break; }
                    if (conflict) break;
                }
            }
            if (bad) break;
            if (conflict) {
                if (tt_process_only_exiter()) return (NTSTATUS)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */;
                wg.wait();
                continue;
            }

            size_t busy_need = 0;
            if ((unmap_n && (!unmap_ops.alloc(unmap_n) ||
                             !tt::try_vec_grow(unmap_vas, unmap_n) ||
                             !tt::try_vec_grow(ivs, unmap_n) ||
                             !tt::checked_add(awe_busy_ranges().size(), unmap_n, &busy_need) ||
                             !tt::try_vec_grow(awe_busy_ranges(), busy_need))) ||
                !freed_slots.alloc((size_t)count))
                return ST_NO_MEMORY;

            for (size_t i = 0; i < (size_t)count; i++) {
                auto vit = p2v.find(pfns.p[i]);
                if (vit != p2v.end()) {
                    for (uintptr_t va : vit->second) {
                        v2p.erase(va);
                        unmap_vas.push_back(va);
                    }
                    p2v.erase(vit);
                }
                auto it = p2s.find(pfns.p[i]);
                if (it != p2s.end()) {
                    freed_slots.p[freed_n++] = it->second.slot;
                    p2s.erase(it);
                    freed++;
                }
            }
            unmap_n = unmap_vas.size();
            if (unmap_n) {
                std::sort(unmap_vas.begin(), unmap_vas.end());
                for (size_t ui = 0; ui < unmap_n; ui++)
                    unmap_ops.p[ui] = { (void *)unmap_vas[ui], 4096u, -1, 0, -1, 0 };
                awe_coalesce_vas(unmap_vas.data(), unmap_vas.size(), ivs);
                busy_owner = awe_busy_add_many_locked(ivs);
                tt_nosuspend_enter();   /* protect VA busy pin across unlocked unmap */
            } else {
                awe_sync_active_locked();
            }
            awe_fd = g_awe_fd;
            break;
        }
    }
    if (!bad && (unmap_n || freed_n)) {
        if (unmap_n) {
            (void)tt_vm_awe_remap_locked(nullptr, 0, unmap_ops.p, unmap_n, true);
            tt::SysvScopedLock lk(g_awe_lock);
            awe_busy_remove_locked(busy_owner);
            tt_nosuspend_leave();
        }
        if (freed_n) {
            awe_zero_slots(awe_fd, freed_slots.p, freed_n);
            tt::SysvScopedLock lk(g_awe_lock);
            auto &slots = awe_free_slots();
            if (tt::try_vec_grow(slots, slots.size() + freed_n))
                slots.insert(slots.end(), freed_slots.p, freed_slots.p + freed_n);
        }
    }
    if (bad) {
        ULONG_PTR z = 0;
        if (!tt_poke_copy(num_pages, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        return ST_INVALID_PARAMETER;
    }
    if (!tt_poke_copy(num_pages, &freed, sizeof freed)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtMapUserPhysicalPages(void *addr, ULONG_PTR num_pages, const ULONG_PTR *pfn_array)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    size_t pfn_bytes = 0;
    if (num_pages > 0 && pfn_array) {
        if (!tt::checked_mul((size_t)num_pages, sizeof(ULONG_PTR), &pfn_bytes)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(pfn_array, pfn_bytes, &pst)) return pst;
    }
    if (!addr || ((uintptr_t)addr & 0xFFFu) != 0) return ST_INVALID_PARAMETER;
    if (num_pages == 0) return ST_SUCCESS;
    size_t total_bytes = 0;
    if (!tt::checked_mul((size_t)num_pages, (size_t)4096u, &total_bytes)) return ST_INVALID_PARAMETER;
    if ((uintptr_t)addr + total_bytes < (uintptr_t)addr) return ST_INVALID_ADDRESS;

    uint8_t *base = (uint8_t *)addr;
    uintptr_t lo = (uintptr_t)base, hi = lo + total_bytes;

    if (!pfn_array) {
        if (!tt_vm_awe_validate_range(addr, total_bytes)) return ST_INVALID_ADDRESS;
        uint64_t owner = 0;
        {
            AweWaitGuard wg;
            while (awe_busy_overlaps_locked(lo, hi)) {
                if (tt_process_only_exiter()) return (NTSTATUS)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */;
                wg.wait();
            }
            size_t busy_need = 0;
            if (!tt::checked_add(awe_busy_ranges().size(), (size_t)1u, &busy_need) ||
                !tt::try_vec_grow(awe_busy_ranges(), busy_need))
                return ST_NO_MEMORY;
            owner = awe_busy_add_one_locked(lo, hi);
            tt_nosuspend_enter();   /* protect VA busy pin across unlocked remap */
        }
        tt_awe_map_op op = { base, total_bytes, -1, 0, -1, 0 };
        int rc = tt_vm_awe_remap_locked(base, total_bytes, &op, 1, false);
        {
            tt::SysvScopedLock lk(g_awe_lock);
            if (rc == 0) {
                for (ULONG_PTR i = 0; i < num_pages; i++)
                    awe_va_unbind_locked((uintptr_t)(base + i * 4096u));
            }
            awe_busy_remove_locked(owner);
            tt_nosuspend_leave();
        }
        return rc == 0 ? ST_SUCCESS : ST_INVALID_ADDRESS;
    }

    const size_t n = (size_t)num_pages;
    awe_buf<ULONG_PTR> pfns, sorted_pfns, prev_pfns;
    awe_buf<uint64_t> slots, gens;
    awe_buf<tt_awe_map_op> ops;
    if (!pfns.alloc(n) || !sorted_pfns.alloc(n) || !prev_pfns.zalloc(n) || !slots.alloc(n) || !ops.alloc(n) || !gens.zalloc(n))
        return ST_NO_MEMORY;
    size_t map_bytes = 0;
    if (!tt::checked_mul(n, sizeof(std::pair<const uintptr_t, awe_va_entry>) + 96u, &map_bytes) ||
        !tt::try_alloc_probe(map_bytes))
        return ST_NO_MEMORY;
    if (!tt_peek_copy(pfns.p, pfn_array, pfn_bytes)) return ST_ACCESS_VIOLATION;
    memcpy(sorted_pfns.p, pfns.p, pfn_bytes);
    std::sort(sorted_pfns.p, sorted_pfns.p + n);
    bool has_dup = false;
    for (size_t i = 1; i < n; i++) {
        if (sorted_pfns.p[i] == sorted_pfns.p[i - 1]) { has_dup = true; break; }
    }

    if (!tt_vm_awe_validate_range(addr, total_bytes)) return ST_INVALID_ADDRESS;

    uint64_t owner = 0;
    {
        AweWaitGuard wg;
        while (awe_busy_overlaps_locked(lo, hi)) {
            if (tt_process_only_exiter()) return (NTSTATUS)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */;
            wg.wait();
        }
        if (g_awe_fd < 0 || has_dup) return ST_INVALID_PARAMETER;

        auto &v2p = awe_va_to_pfn();
        auto &p2s = awe_pfn_to_slot();

        for (size_t i = 0; i < n; i++) {
            auto it = p2s.find(pfns.p[i]);
            if (it == p2s.end()) return ST_INVALID_PARAMETER;
            slots.p[i] = it->second.slot;
        }
        size_t busy_need = 0;
        if (!tt::checked_add(awe_busy_ranges().size(), (size_t)1u, &busy_need) ||
            !tt::try_vec_grow(awe_busy_ranges(), busy_need))
            return ST_NO_MEMORY;
        for (size_t i = 0; i < n; i++) {
            p2s[pfns.p[i]].busy++;
            int prev_fd = -1;
            uint64_t prev_off = 0;
            auto pit = v2p.find((uintptr_t)(base + i * 4096u));
            if (pit != v2p.end()) {
                auto sit = p2s.find(pit->second.pfn);
                if (sit != p2s.end()) {
                    prev_pfns.p[i] = pit->second.pfn;
                    sit->second.busy++;
                    prev_fd = g_awe_fd;
                    prev_off = sit->second.slot * 4096ull;
                }
            }
            ops.p[i] = { base + i * 4096u, 4096u, g_awe_fd, slots.p[i] * 4096ull, prev_fd, prev_off };
        }
        owner = awe_busy_add_one_locked(lo, hi);
        tt_nosuspend_enter();   /* protect PFN busy pins & VA busy range across unlocked remap */
    }

    int rc = tt_vm_awe_remap_locked(base, total_bytes, ops.p, n, false, gens.p);

    {
        tt::SysvScopedLock lk(g_awe_lock);
        auto &p2s = awe_pfn_to_slot();
        if (rc == 0) {
            for (size_t i = 0; i < n; i++)
                awe_va_bind_locked((uintptr_t)(base + i * 4096u), pfns.p[i], gens.p[i]);
        }
        for (size_t i = 0; i < n; i++) {
            auto it = p2s.find(pfns.p[i]);
            if (it != p2s.end() && it->second.busy) it->second.busy--;
            if (prev_pfns.p[i]) {
                auto pit = p2s.find(prev_pfns.p[i]);
                if (pit != p2s.end() && pit->second.busy) pit->second.busy--;
            }
        }
        awe_busy_remove_locked(owner);
        tt_nosuspend_leave();
    }
    return rc == 0 ? ST_SUCCESS : ST_INVALID_ADDRESS;
}

static WINAPI NTSTATUS tt_NtMapUserPhysicalPagesScatter(void *const *virtual_addrs, ULONG_PTR num_pages,
                                                        const ULONG_PTR *pfn_array)
{
    if (num_pages == 0) return ST_SUCCESS;
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    size_t va_bytes = 0, pfn_bytes = 0;
    if (!virtual_addrs || !tt::checked_mul((size_t)num_pages, sizeof(void *), &va_bytes))
        return ST_ACCESS_VIOLATION;
    if (!tt_probe_read_range(virtual_addrs, va_bytes, &pst)) return pst;
    if (pfn_array) {
        if (!tt::checked_mul((size_t)num_pages, sizeof(ULONG_PTR), &pfn_bytes)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(pfn_array, pfn_bytes, &pst)) return pst;
    }

    const size_t n = (size_t)num_pages;
    awe_buf<void *> vas;
    awe_buf<uintptr_t> sorted_vas;
    awe_buf<size_t> order;
    awe_buf<ULONG_PTR> pfns, sorted_pfns, prev_pfns;
    awe_buf<uint8_t> has_slot;
    awe_buf<uint64_t> target_slot, gens;
    awe_buf<tt_awe_map_op> ops;
    if (!vas.alloc(n) || !sorted_vas.alloc(n) || !order.alloc(n) || !prev_pfns.zalloc(n) || !ops.alloc(n))
        return ST_NO_MEMORY;
    if (pfn_array && (!pfns.alloc(n) || !sorted_pfns.alloc(n) || !has_slot.zalloc(n) || !target_slot.zalloc(n) || !gens.zalloc(n)))
        return ST_NO_MEMORY;
    size_t map_bytes = 0;
    if (pfn_array && (!tt::checked_mul(n, sizeof(std::pair<const uintptr_t, awe_va_entry>) + 96u, &map_bytes) ||
                      !tt::try_alloc_probe(map_bytes)))
        return ST_NO_MEMORY;

    if (!tt_peek_copy(vas.p, virtual_addrs, va_bytes)) return ST_ACCESS_VIOLATION;
    if (pfn_array && !tt_peek_copy(pfns.p, pfn_array, pfn_bytes)) return ST_ACCESS_VIOLATION;

    for (size_t i = 0; i < n; i++) {
        uintptr_t a = (uintptr_t)vas.p[i];
        if (!a || (a & 0xFFFu) != 0) return ST_INVALID_PARAMETER;
        order.p[i] = i;
    }
    std::sort(order.p, order.p + n, [&](size_t a, size_t b) { return (uintptr_t)vas.p[a] < (uintptr_t)vas.p[b]; });
    for (size_t i = 0; i < n; i++) {
        sorted_vas.p[i] = (uintptr_t)vas.p[order.p[i]];
        if (i > 0 && sorted_vas.p[i] == sorted_vas.p[i - 1]) return ST_INVALID_PARAMETER;
    }

    size_t nz_pfns = 0;
    bool dup_pfn = false;
    if (pfn_array) {
        for (size_t i = 0; i < n; i++) {
            if (pfns.p[i] != 0) sorted_pfns.p[nz_pfns++] = pfns.p[i];
        }
        std::sort(sorted_pfns.p, sorted_pfns.p + nz_pfns);
        for (size_t i = 1; i < nz_pfns; i++) {
            if (sorted_pfns.p[i] == sorted_pfns.p[i - 1]) { dup_pfn = true; break; }
        }
    }

    std::vector<std::pair<uintptr_t, uintptr_t>> ivs;
    if (!tt::try_vec_grow(ivs, n)) return ST_NO_MEMORY;
    awe_coalesce_vas(sorted_vas.p, n, ivs);
    uint64_t owner = 0;
    {
        AweWaitGuard wg;
        while (awe_busy_overlaps_any_locked(ivs)) {
            if (tt_process_only_exiter()) return (NTSTATUS)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */;
            wg.wait();
        }
        auto &v2p = awe_va_to_pfn();
        auto &p2s = awe_pfn_to_slot();

        if (!pfn_array) {
            size_t busy_need = 0;
            if (!tt::checked_add(awe_busy_ranges().size(), ivs.size(), &busy_need) ||
                !tt::try_vec_grow(awe_busy_ranges(), busy_need))
                return ST_NO_MEMORY;
            for (size_t i = 0; i < n; i++) {
                uintptr_t va = sorted_vas.p[i];
                int prev_fd = -1;
                uint64_t prev_off = 0;
                auto pit = v2p.find(va);
                if (pit != v2p.end()) {
                    auto sit = p2s.find(pit->second.pfn);
                    if (sit != p2s.end()) {
                        prev_pfns.p[i] = pit->second.pfn;
                        sit->second.busy++;
                        prev_fd = g_awe_fd;
                        prev_off = sit->second.slot * 4096ull;
                    }
                }
                ops.p[i] = { (void *)va, 4096u, -1, 0, prev_fd, prev_off };
            }
        } else {
            if (dup_pfn) return ST_INVALID_PARAMETER;
            for (size_t i = 0; i < n; i++) {
                ULONG_PTR pfn = pfns.p[i];
                if (pfn == 0) continue; /* 0 PFN in scatter unmaps that VA slot */
                if (g_awe_fd < 0) return ST_INVALID_PARAMETER;
                auto it = p2s.find(pfn);
                if (it == p2s.end()) return ST_INVALID_PARAMETER;
                has_slot.p[i] = 1;
                target_slot.p[i] = it->second.slot;
            }
            size_t busy_need = 0;
            if (!tt::checked_add(awe_busy_ranges().size(), ivs.size(), &busy_need) ||
                !tt::try_vec_grow(awe_busy_ranges(), busy_need))
                return ST_NO_MEMORY;
            for (size_t i = 0; i < n; i++) {
                size_t idx = order.p[i];
                if (has_slot.p[idx]) p2s[pfns.p[idx]].busy++;
                int prev_fd = -1;
                uint64_t prev_off = 0;
                auto pit = v2p.find((uintptr_t)vas.p[idx]);
                if (pit != v2p.end()) {
                    auto sit = p2s.find(pit->second.pfn);
                    if (sit != p2s.end()) {
                        prev_pfns.p[i] = pit->second.pfn;
                        sit->second.busy++;
                        prev_fd = g_awe_fd;
                        prev_off = sit->second.slot * 4096ull;
                    }
                }
                ops.p[i] = {
                    vas.p[idx], 4096u,
                    has_slot.p[idx] ? g_awe_fd : -1,
                    has_slot.p[idx] ? target_slot.p[idx] * 4096ull : 0,
                    prev_fd, prev_off
                };
            }
        }
        owner = awe_busy_add_many_locked(ivs);
        tt_nosuspend_enter();   /* protect PFN busy pins & VA busy ranges across unlocked scatter remap */
    }

    int rc = tt_vm_awe_remap_locked(nullptr, 0, ops.p, n, false, pfn_array ? gens.p : nullptr);

    {
        tt::SysvScopedLock lk(g_awe_lock);
        auto &p2s = awe_pfn_to_slot();
        if (rc == 0) {
            for (size_t i = 0; i < n; i++) {
                size_t idx = order.p[i];
                if (pfn_array && has_slot.p[idx]) awe_va_bind_locked((uintptr_t)vas.p[idx], pfns.p[idx], gens.p[i]);
                else awe_va_unbind_locked((uintptr_t)vas.p[idx]);
            }
        }
        for (size_t i = 0; i < n; i++) {
            size_t idx = order.p[i];
            if (pfn_array && has_slot.p[idx]) {
                auto it = p2s.find(pfns.p[idx]);
                if (it != p2s.end() && it->second.busy) it->second.busy--;
            }
            if (prev_pfns.p[i]) {
                auto pit = p2s.find(prev_pfns.p[i]);
                if (pit != p2s.end() && pit->second.busy) pit->second.busy--;
            }
        }
        awe_busy_remove_locked(owner);
        tt_nosuspend_leave();
    }
    return rc == 0 ? ST_SUCCESS : ST_INVALID_ADDRESS;
}

/* Shared internal hooks for kernelbase_p3_ext.cpp Win32 AWE wrappers. */
NTSTATUS tt_nt_awe_allocate(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array)
{
    return tt_NtAllocateUserPhysicalPages(process, num_pages, pfn_array);
}
NTSTATUS tt_nt_awe_free(HANDLE process, ULONG_PTR *num_pages, const ULONG_PTR *pfn_array)
{
    return tt_NtFreeUserPhysicalPages(process, num_pages, pfn_array);
}
NTSTATUS tt_nt_awe_map(void *addr, ULONG_PTR num_pages, const ULONG_PTR *pfn_array)
{
    return tt_NtMapUserPhysicalPages(addr, num_pages, pfn_array);
}
void tt_awe_on_virtual_free(void *base, size_t size, uint64_t gen)
{
    if (!base || !size) return;
    if (__atomic_load_n(&g_awe_active, __ATOMIC_ACQUIRE) == 0) return;
    uintptr_t lo = (uintptr_t)base;
    uintptr_t hi = (lo <= UINTPTR_MAX - size) ? (lo + size) : UINTPTR_MAX;
    AweWaitGuard wg;
    while (awe_busy_overlaps_locked(lo, hi)) {
        if (tt_process_only_exiter()) return;
        wg.wait();
    }
    auto &v2p = awe_va_to_pfn();
    bool erased = false;
    for (auto it = v2p.lower_bound(lo); it != v2p.end() && it->first < hi; ) {
        if (it->second.gen == gen) {
            awe_p2v_remove_va_locked(it->second.pfn, it->first);
            it = v2p.erase(it);
            erased = true;
        } else ++it;
    }
    if (erased) awe_sync_active_locked();
}

/* x86 has four arguments (its stub: ret 16). Which one x64 has besides is not proven: the last one is left out */
static WINAPI NTSTATUS tt_NtCreatePartition(HANDLE parent_h, HANDLE *out_handle, DWORD desired_access,
#if TT_64
                                            const OA *oa, ULONG preferred_node)
{
#else
                                            const OA *oa)
{
    ULONG preferred_node = 0;
#endif
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out_handle, sizeof(HANDLE), &pst)) return pst;
    tt_probed_oa poa;
    if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, true)) return st;
    if (preferred_node != 0 && preferred_node != 0xFFFFFFFFu) return ST_INVALID_PARAMETER;

    tt::Ref parent_ref;
    mem_partition_obj *parent_mp = nullptr;
    if (parent_h) {
        if (NTSTATUS perr = part_ref(parent_h, PART_MODIFY_ACCESS, parent_ref, &parent_mp))
            return perr;
    }

    std::u16string obj_name;
    bool has_name = false;
    if (poa.present && poa.oa.ObjectName && poa.us.Length) {
        obj_name.assign((const char16_t *)poa.buf.data(), poa.buf.size());
        has_name = true;
    }
    if (poa.present && poa.oa.RootDirectory) {
        if (is_pseudo_handle(poa.oa.RootDirectory, true)) return ST_OBJECT_TYPE_MISMATCH;
        tt::Ref rr = tt::handle(poa.oa.RootDirectory, 0);
        if (!rr) return ST_INVALID_HANDLE;
        std::u16string dpath;
        if (!tt_nt_dir_path(poa.oa.RootDirectory, dpath)) return ST_OBJECT_TYPE_MISMATCH;
        if (!poa.oa.ObjectName) return (NTSTATUS)0xC0000033; /* STATUS_OBJECT_NAME_INVALID */
        if (!has_name) return ST_OBJECT_TYPE_MISMATCH;
        if (obj_name[0] == u'\\') return (NTSTATUS)0xC000003B; /* STATUS_OBJECT_PATH_SYNTAX_BAD */
        obj_name = (dpath == u"\\" ? dpath : dpath + u'\\') + obj_name;
    }

    if (desired_access & 0x0CE00000u) return ST_ACCESS_DENIED;
    if ((desired_access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    DWORD granted = map_part_access(desired_access) | (desired_access & 0x01000000u);
    std::vector<BYTE> sd;
    if (poa.present) if (NTSTATUS st = tt_sd_for_new(poa.oa.SecurityDescriptor, TT_OBJ_CUSTOM, PART_OBJ_KIND, &sd)) return st;
    const bool perm = poa.present && (poa.oa.Attributes & 0x10u /* OBJ_PERMANENT */) != 0;
    if (perm && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    const bool inherit = poa.present && (poa.oa.Attributes & OBJ_INHERIT) != 0;
    if (has_name) {
        bool ci = (poa.oa.Attributes & 0x40u /* OBJ_CASE_INSENSITIVE */) != 0;
        std::u16string key = part_norm_name(obj_name, ci);
        std::u16string mp_name;
        if (!tt::try_str_reserve(mp_name, obj_name.size())) return ST_NO_MEMORY;
        mp_name.assign(obj_name);
        HANDLE out_h = nullptr;
        NTSTATUS out_st = ST_SUCCESS;
        tt_object *found_obj = nullptr;
        tt_object *unpin_obj = nullptr;
        tt_object *pin_obj = nullptr;
        std::vector<tt_object *> dead;
        {
        tt::SysvScopedLock lk(g_part_lock);
        auto &v = named_parts();
        for (size_t i = 0; i < v.size(); ) {
            if (!tt_object_is_permanent(v[i].obj) && __atomic_load_n(&v[i].obj->handles, __ATOMIC_ACQUIRE) <= 0) {
                if (tt::try_vec_grow(dead, dead.size() + 1)) {
                    dead.push_back(v[i].obj);
                    if (i + 1 < v.size()) v[i] = std::move(v.back());
                    v.pop_back();
                    continue;
                }
                ++i;
                continue;
            }
            if (part_norm_name(v[i].name, ci) == key) {
                if (tt_object_handle_pin(v[i].obj)) {
                    if (!(poa.oa.Attributes & OBJ_OPENIF)) {
                        unpin_obj = v[i].obj;
                        out_st = ST_OBJECT_NAME_COLLISION;
                    } else if (NTSTATUS pst_sd = part_sd_allows(v[i].obj, desired_access, &granted)) {
                        unpin_obj = v[i].obj;
                        out_st = pst_sd;
                    } else {
                        found_obj = v[i].obj;
                        out_st = ST_OBJECT_NAME_EXISTS;
                    }
                    break;
                }
                if (!tt_object_is_permanent(v[i].obj)) {
                    if (tt::try_vec_grow(dead, dead.size() + 1)) {
                        dead.push_back(v[i].obj);
                        if (i + 1 < v.size()) v[i] = std::move(v.back());
                        v.pop_back();
                        continue;
                    }
                    ++i;
                    continue;
                }
                if (!(poa.oa.Attributes & OBJ_OPENIF)) {
                    out_st = ST_OBJECT_NAME_COLLISION;
                } else if (NTSTATUS pst_sd = part_sd_allows(v[i].obj, desired_access, &granted)) {
                    out_st = pst_sd;
                } else {
                    __atomic_add_fetch(&v[i].obj->refs, 1, __ATOMIC_ACQ_REL);
                    __atomic_add_fetch(&v[i].obj->handles, 1, __ATOMIC_ACQ_REL);
                    found_obj = v[i].obj;
                    out_st = ST_OBJECT_NAME_EXISTS;
                }
                break;
            }
            ++i;
        }
        if (out_st == ST_SUCCESS) {
            if (!tt::try_vec_grow(v, v.size() + 1)) { out_st = ST_NO_MEMORY; }
            else {
            tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
            if (!o) { out_st = ST_NO_MEMORY; }
            else {
                mem_partition_obj *mp = new (std::nothrow) mem_partition_obj();
                if (!mp) { tt_object_release(o); out_st = ST_NO_MEMORY; }
                else {
                    mp->id = g_next_part_id++;
                    mp->name = std::move(mp_name);
                    mp->owner = o;
                    o->u.custom.kind = PART_OBJ_KIND;
                    o->u.custom.data = mp;
                    o->u.custom.destroy = part_destroy;
                    o->u.custom.last_close = part_last_close;
                    if (!sd.empty()) tt_object_sd_set_raw(o, sd.data(), sd.size());
                    if (perm) tt_object_set_permanent(o, true);
                    __atomic_add_fetch(&o->refs, 2, __ATOMIC_ACQ_REL); /* registry ref + poke pin */
                    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, granted);
                    if (!h) {
                        if (perm) tt_object_set_permanent(o, false);
                        tt_object_release(o);
                        tt_object_release(o);
                        tt_object_release(o);
                        out_st = ST_NO_MEMORY;
                    } else {
                        v.push_back({ std::move(obj_name), o });
                        out_h = h;
                        pin_obj = o;
                    }
                }
            }
            }
        }
        }
        for (tt_object *d : dead) tt_object_release(d);
        if (unpin_obj) { tt_object_handle_unpin(unpin_obj); return out_st; }
        if (found_obj) {
            __atomic_add_fetch(&found_obj->refs, 1, __ATOMIC_ACQ_REL);
            out_h = tt_handle_alloc_counted(found_obj, granted, inherit, true);
            if (!out_h) { tt_object_release(found_obj); tt_object_release(found_obj); return ST_NO_MEMORY; }
            pin_obj = found_obj;
        }
        if (out_st != ST_SUCCESS && out_st != ST_OBJECT_NAME_EXISTS) {
            if (pin_obj) tt_object_release(pin_obj);
            return out_st;
        }
        bool poked = tt_poke_copy(out_handle, &out_h, sizeof out_h);
        if (!poked) {
            if (perm && !found_obj && pin_obj) tt_object_set_permanent(pin_obj, false);
            if (pin_obj) tt_handle_close_if(out_h, pin_obj);
        }
        if (pin_obj) tt_object_release(pin_obj);
        return poked ? out_st : ST_ACCESS_VIOLATION;
    }

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return ST_NO_MEMORY;
    mem_partition_obj *mp = new (std::nothrow) mem_partition_obj();
    if (!mp) { tt_object_release(o); return ST_NO_MEMORY; }
    {
        tt::SysvScopedLock lk(g_part_lock);
        mp->id = g_next_part_id++;
    }
    o->u.custom.kind = PART_OBJ_KIND;
    o->u.custom.data = mp;
    o->u.custom.destroy = part_destroy;
    if (!sd.empty()) tt_object_sd_set_raw(o, sd.data(), sd.size());
    if (perm) tt_object_set_permanent(o, true);
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, granted);
    if (!h) {
        if (perm) tt_object_set_permanent(o, false);
        tt_object_release(o);
        tt_object_release(o);
        return ST_NO_MEMORY;
    }
    bool poked = tt_poke_copy(out_handle, &h, sizeof h);
    if (!poked) {
        if (perm) tt_object_set_permanent(o, false);
        tt_handle_close_if(h, o);
    }
    tt_object_release(o);
    return poked ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_NtOpenPartition(HANDLE *out_handle, DWORD desired_access, const OA *oa)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out_handle, sizeof(HANDLE), &pst)) return pst;
    if (!oa) return ST_INVALID_PARAMETER;
    tt_probed_oa poa;
    if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, false)) return st;
    if (!poa.oa.ObjectName) return (NTSTATUS)0xC0000033 /* STATUS_OBJECT_NAME_INVALID */;
    std::u16string name((const char16_t *)poa.buf.data(), poa.buf.size());
    if (poa.oa.RootDirectory) {
        if (is_pseudo_handle(poa.oa.RootDirectory, true)) return ST_OBJECT_TYPE_MISMATCH;
        tt::Ref rr = tt::handle(poa.oa.RootDirectory, 0);
        if (!rr) return ST_INVALID_HANDLE;
        std::u16string dpath;
        if (!tt_nt_dir_path(poa.oa.RootDirectory, dpath)) return ST_OBJECT_TYPE_MISMATCH;
        if (name.empty()) return ST_OBJECT_TYPE_MISMATCH;
        if (name[0] == u'\\') return (NTSTATUS)0xC000003B; /* STATUS_OBJECT_PATH_SYNTAX_BAD */
        name = (dpath == u"\\" ? dpath : dpath + u'\\') + name;
    } else if (name.empty()) {
        return (NTSTATUS)0xC0000033 /* STATUS_OBJECT_NAME_INVALID */;
    }
    bool ci = (poa.oa.Attributes & 0x40u /* OBJ_CASE_INSENSITIVE */) != 0;
    std::u16string key_ci = part_norm_name(name, true);
    if (!desired_access || (desired_access & ~0xF30F0003u)) return ST_ACCESS_DENIED;
    if ((desired_access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    DWORD granted = map_part_access(desired_access) | (desired_access & 0x01000000u);

    const bool inherit = (poa.oa.Attributes & OBJ_INHERIT) != 0;
    if (key_ci == u"\\kernelobjects\\memorypartition0") {
        tt_object *sys_o = get_system_partition();
        if (!sys_o) return ST_NO_MEMORY;
        if (NTSTATUS pst_sd = part_sd_allows(sys_o, desired_access, &granted)) return pst_sd;
        __atomic_add_fetch(&sys_o->refs, 2, __ATOMIC_ACQ_REL);
        HANDLE h = tt_handle_alloc_flags_access(sys_o, inherit ? 1u : 0u, granted);
        if (!h) { tt_object_release(sys_o); tt_object_release(sys_o); return ST_NO_MEMORY; }
        bool poked = tt_poke_copy(out_handle, &h, sizeof h);
        if (!poked) tt_handle_close_if(h, sys_o);
        tt_object_release(sys_o);
        return poked ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }

    std::u16string key = part_norm_name(name, ci);
    tt_object *found_obj = nullptr;
    tt_object *unpin_obj = nullptr;
    NTSTATUS out_st = ST_OBJECT_NAME_NOT_FOUND;
    std::vector<tt_object *> dead;
    {
        tt::SysvScopedLock lk(g_part_lock);
        auto &v = named_parts();
        for (size_t i = 0; i < v.size(); ) {
            if (!tt_object_is_permanent(v[i].obj) && __atomic_load_n(&v[i].obj->handles, __ATOMIC_ACQUIRE) <= 0) {
                if (tt::try_vec_grow(dead, dead.size() + 1)) {
                    dead.push_back(v[i].obj);
                    if (i + 1 < v.size()) v[i] = std::move(v.back());
                    v.pop_back();
                    continue;
                }
                ++i;
                continue;
            }
            if (part_norm_name(v[i].name, ci) == key) {
                if (tt_object_handle_pin(v[i].obj)) {
                    if (NTSTATUS pst_sd = part_sd_allows(v[i].obj, desired_access, &granted)) {
                        unpin_obj = v[i].obj;
                        out_st = pst_sd;
                    } else {
                        found_obj = v[i].obj;
                        out_st = ST_SUCCESS;
                    }
                    break;
                }
                if (!tt_object_is_permanent(v[i].obj)) {
                    if (tt::try_vec_grow(dead, dead.size() + 1)) {
                        dead.push_back(v[i].obj);
                        if (i + 1 < v.size()) v[i] = std::move(v.back());
                        v.pop_back();
                        continue;
                    }
                    ++i;
                    continue;
                }
                if (NTSTATUS pst_sd = part_sd_allows(v[i].obj, desired_access, &granted)) {
                    out_st = pst_sd;
                } else {
                    __atomic_add_fetch(&v[i].obj->refs, 1, __ATOMIC_ACQ_REL);
                    __atomic_add_fetch(&v[i].obj->handles, 1, __ATOMIC_ACQ_REL);
                    found_obj = v[i].obj;
                    out_st = ST_SUCCESS;
                }
                break;
            }
            ++i;
        }
    }
    for (tt_object *d : dead) tt_object_release(d);
    if (unpin_obj) { tt_object_handle_unpin(unpin_obj); return out_st; }
    if (!found_obj) return out_st;
    __atomic_add_fetch(&found_obj->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE out_h = tt_handle_alloc_counted(found_obj, granted, inherit, true);
    if (!out_h) { tt_object_release(found_obj); tt_object_release(found_obj); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out_handle, &out_h, sizeof out_h);
    if (!poked) tt_handle_close_if(out_h, found_obj);
    tt_object_release(found_obj);
    return poked ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_NtManagePartition(HANDLE target_h, HANDLE source_h, ULONG info_class,
                                            void *info_buf, ULONG info_len)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    bool is_query = (info_class == 0 || info_class == 5 || info_class == 7 || info_class == 9 || info_class == 10);
    if (info_len) {
        if (is_query) {
            if (!tt_probe_write_range(info_buf, info_len, &pst)) return pst;
        } else {
            if (!tt_probe_read_range(info_buf, info_len, &pst)) return pst;
        }
    }
    tt::Ref tref, sref;
    mem_partition_obj *tmp = nullptr, *smp = nullptr;
    if (NTSTATUS err = part_ref(target_h, is_query ? PART_QUERY_ACCESS : PART_MODIFY_ACCESS, tref, &tmp))
        return err;
    if (source_h) {
        if (NTSTATUS err = part_ref(source_h, PART_QUERY_ACCESS, sref, &smp))
            return err;
    }
    if (info_class >= 15) return ST_INVALID_INFO_CLASS_;

    if (info_class == 0 /* SystemMemoryPartitionInformation */) {
        constexpr ULONG base_sz = (ULONG)offsetof(MEMORY_PARTITION_CONFIGURATION_INFORMATION_, StandbyPageCountByPriority);
        constexpr ULONG full_sz = (ULONG)sizeof(MEMORY_PARTITION_CONFIGURATION_INFORMATION_);
        if (info_len < base_sz || !info_buf) return ST_INFO_LEN_MISMATCH_;

        MEMORY_PARTITION_CONFIGURATION_INFORMATION_ cfg = {};
        if (!tt_peek_copy(&cfg, info_buf, std::min<ULONG>(info_len, 12u))) return ST_ACCESS_VIOLATION; /* Flags, NumaNode, Channel input fields */
        if (cfg.NumaNode != 0 && cfg.NumaNode != 0xFFFFFFFFu) return ST_INVALID_PARAMETER;

        long phys = sysconf(_SC_PHYS_PAGES);
        long avail = sysconf(_SC_AVPHYS_PAGES);
        SIZE_T total_p = phys > 0 ? (SIZE_T)phys : (SIZE_T)(1024 * 1024);
        SIZE_T avail_p = avail > 0 ? (SIZE_T)avail : total_p / 2;
        if (avail_p > total_p) avail_p = total_p;

        cfg.NumberOfNumaNodes = 1;
        cfg.ResidentAvailablePages = avail_p;
        cfg.CommittedPages = total_p - avail_p;
        cfg.CommitLimit = total_p;
        cfg.PeakCommitment = cfg.CommittedPages;
        cfg.TotalNumberOfPages = total_p;
        cfg.AvailablePages = avail_p;
        cfg.FreePages = avail_p;
        cfg.ZeroPages = avail_p / 2;
        cfg.StandbyPages = avail_p / 4;
        cfg.MaximumCommitLimit = total_p;
        {
            tt::SysvScopedLock lk(tmp->lock);
            cfg.PartitionId = tmp->id;
        }
        return tt_poke_copy(info_buf, &cfg, std::min<ULONG>(info_len, full_sz)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    if (info_class == 6 /* SetAttributes */ || info_class == 12 /* ClearAttributes */) {
        if (info_len != sizeof(ULONG) || !info_buf) return ST_INFO_LEN_MISMATCH_;
        ULONG bits = 0;
        if (!tt_peek_copy(&bits, info_buf, sizeof bits)) return ST_ACCESS_VIOLATION;
        tt::SysvScopedLock lk(tmp->lock);
        if (info_class == 6) tmp->attributes |= bits;
        else tmp->attributes &= ~bits;
        return ST_SUCCESS;
    }
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtReplacePartitionUnit(const UNICODE_STRING *target_path,
                                                 const UNICODE_STRING *spare_path, ULONG flags)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    std::u16string tstr, sstr;
    if (!target_path || !spare_path) return ST_INVALID_PARAMETER;
    if (!tt_probe_unicode_string(target_path, tstr, &pst)) return pst;
    if (!tt_probe_unicode_string(spare_path, sstr, &pst)) return pst;
    if (flags != 0) return ST_INVALID_PARAMETER;
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtPssCaptureVaSpaceBulk(HANDLE process, void *base_addr, void *bulk_info,
                                                  SIZE_T bulk_len, SIZE_T *ret_len)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (ret_len && !tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return pst;
    if (!bulk_info) return ST_ACCESS_VIOLATION;
    if (bulk_len && !tt_probe_write_range(bulk_info, bulk_len, &pst)) return pst;

    /* Validate ProcessHandle: requires PROCESS_QUERY_INFORMATION (0x0400) | PROCESS_VM_READ (0x0010). */
    bool is_self = false;
    if (process == (HANDLE)(LONG_PTR)-1) {
        is_self = true;
    } else {
        if (is_pseudo_handle(process, true)) return ST_OBJECT_TYPE_MISMATCH;
        DWORD acc; tt::Ref pr = tt_ref_rights(process, 0, &acc);
        if (!pr) return ST_INVALID_HANDLE;
        if (pr->type != TT_OBJ_PROCESS) return ST_OBJECT_TYPE_MISMATCH;
        if (acc && ((acc & 0x0410u) != 0x0410u)) return ST_ACCESS_DENIED;
        is_self = pr->u.process.pid == 0 || tt_process_is_self(pr.get());
    }

    constexpr SIZE_T hdr_sz = sizeof(NTPSS_MEMORY_BULK_INFORMATION_);
    if (bulk_len < hdr_sz) {
        if (ret_len) {
            SIZE_T need = hdr_sz + sizeof(MBI);
            if (!tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        }
        return ST_INFO_LEN_MISMATCH_;
    }

    NTPSS_MEMORY_BULK_INFORMATION_ hdr = {};
    if (!tt_peek_copy(&hdr, bulk_info, hdr_sz)) return ST_ACCESS_VIOLATION;
    if (hdr.QueryFlags & ~0x7u) return ST_INVALID_PARAMETER;

    SIZE_T max_entries = (bulk_len - hdr_sz) / sizeof(MBI);
    if (max_entries == 0) {
        if (ret_len) {
            SIZE_T need = hdr_sz + sizeof(MBI);
            if (!tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        }
        return ST_BUFFER_TOO_SMALL_;
    }

    uintptr_t limit = tt_max_app_address();
    uintptr_t cur = (uintptr_t)base_addr & ~(uintptr_t)0xFFFu;
    if (cur >= limit) {
        hdr.NumberOfEntries = 0;
        hdr.NextValidAddress = nullptr;
        if (!tt_poke_copy(bulk_info, &hdr, hdr_sz)) return ST_ACCESS_VIOLATION;
        if (ret_len) {
            SIZE_T used = hdr_sz;
            if (!tt_poke_copy(ret_len, &used, sizeof used)) return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }

    ULONG count = 0;
    uint8_t *dst = (uint8_t *)bulk_info + hdr_sz;
    void *next_va = nullptr;
    while (cur < limit) {
        if (count >= max_entries) {
            next_va = (void *)cur;
            break;
        }
        MBI m = {};
        SIZE_T mret = 0;
        NTSTATUS qst = is_self ? (query((void *)cur, &m) ? ST_SUCCESS : ST_INVALID_PARAMETER)
                               : tt_nt_query_virtual_memory_internal(process, (void *)cur, 0 /* MemoryBasicInformation */, &m, sizeof m, &mret);
        if (qst != ST_SUCCESS || m.RegionSize == 0) break;
        if (!tt_poke_copy(dst + (size_t)count * sizeof(MBI), &m, sizeof m)) return ST_ACCESS_VIOLATION;
        count++;
        uintptr_t adv = (uintptr_t)m.BaseAddress + m.RegionSize;
        if (adv <= cur || adv >= limit) break;
        cur = adv;
    }

    hdr.NumberOfEntries = count;
    hdr.NextValidAddress = next_va;
    if (!tt_poke_copy(bulk_info, &hdr, hdr_sz)) return ST_ACCESS_VIOLATION;
    if (ret_len) {
        SIZE_T used = hdr_sz + (size_t)count * sizeof(MBI);
        if (!tt_poke_copy(ret_len, &used, sizeof used)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtMapCMFModule(ULONG what, ULONG index, ULONG *cache_index_out,
                                         ULONG *cache_flags_out, ULONG *view_size_out, void **base_out)
{
    (void)index;
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (cache_index_out && !tt_probe_write_range(cache_index_out, sizeof *cache_index_out, &pst)) return pst;
    if (cache_flags_out && !tt_probe_write_range(cache_flags_out, sizeof *cache_flags_out, &pst)) return pst;
    if (view_size_out && !tt_probe_write_range(view_size_out, sizeof *view_size_out, &pst)) return pst;
    if (base_out && !tt_probe_write_range(base_out, sizeof *base_out, &pst)) return pst;
    if (what > 2) return ST_INVALID_PARAMETER;
    return ST_OBJECT_NAME_NOT_FOUND;
}

#define VM_NTZW(n) TT_X(Nt##n), { "Zw" #n, (void *)tt_Nt##n }

DWORD tt_part_rights(DWORD access) { return map_part_access(access); }

TT_EXPORTS("ntdll", ntdll_vm,
    TT_X(NtCreateSection), TT_X(NtCreateSectionEx), TT_X(NtOpenSection), TT_X(NtExtendSection), TT_X(NtMapViewOfSection), TT_X(NtMapViewOfSectionEx),
    TT_X(NtUnmapViewOfSection), TT_X(NtUnmapViewOfSectionEx), TT_X(NtAreMappedFilesTheSame), TT_X(NtAllocateVirtualMemory), TT_X(NtAllocateVirtualMemoryEx),
    TT_X(NtLockVirtualMemory), TT_X(NtUnlockVirtualMemory), TT_X(NtFlushVirtualMemory), TT_X(NtSetInformationVirtualMemory),
    { "ZwCreateSection", (void *)tt_NtCreateSection }, { "ZwOpenSection", (void *)tt_NtOpenSection },
    { "ZwExtendSection", (void *)tt_NtExtendSection },
    { "ZwMapViewOfSection", (void *)tt_NtMapViewOfSection }, { "ZwUnmapViewOfSection", (void *)tt_NtUnmapViewOfSection },
    { "ZwAllocateVirtualMemory", (void *)tt_NtAllocateVirtualMemory }, { "ZwAllocateVirtualMemoryEx", (void *)tt_NtAllocateVirtualMemoryEx },
    { "ZwFlushVirtualMemory", (void *)tt_NtFlushVirtualMemory }, { "ZwSetInformationVirtualMemory", (void *)tt_NtSetInformationVirtualMemory },
    VM_NTZW(AllocateUserPhysicalPages), VM_NTZW(AllocateUserPhysicalPagesEx),
    VM_NTZW(FreeUserPhysicalPages), VM_NTZW(MapUserPhysicalPages), VM_NTZW(MapUserPhysicalPagesScatter),
    VM_NTZW(CreatePartition), VM_NTZW(OpenPartition), VM_NTZW(ManagePartition), VM_NTZW(ReplacePartitionUnit),
    VM_NTZW(PssCaptureVaSpaceBulk), VM_NTZW(MapCMFModule))
TT_EXPORTS("kernel32", vm_k32,
    TT_X(MapViewOfFile3), TT_X(MapViewOfFile3FromApp), TT_X(MapViewOfFileFromApp), TT_X(MapViewOfFileExNuma), TT_X(MapViewOfFileNuma2),
    TT_X(CreateFileMappingNumaW), TT_X(CreateFileMappingFromApp), TT_X(CreateFileMapping2), TT_X(VirtualAlloc2), TT_X(VirtualAlloc2FromApp),
    TT_X(VirtualLock), TT_X(VirtualUnlock), TT_X(K32QueryWorkingSet), { "QueryWorkingSet", (void *)tt_K32QueryWorkingSet })
TT_EXPORTS("psapi", vm_psapi, { "QueryWorkingSet", (void *)tt_K32QueryWorkingSet })
