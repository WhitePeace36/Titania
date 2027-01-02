/* kernel32_heap.cpp: the process heap, HeapAlloc & co, Local/Global memory (split from kernel32.cpp) */
#include "kernel32_internal.h"
#include "util/nested_suspend.h"
#include "util/code_ptr.h"
#include "util/far_call.h"
#include "util/guest_copy.h"
#include "util/guest_raise.h"
#include "util/k32_alloc.h"
#include "util/plain_lock.h"
#include "util/proc_numbers.h"
#include "util/readlink_str.h"
#include "util/keep_last_error.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/wow64_mirror.h"
#include <limits.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unordered_map>

/* ------------------------------------------------------------------ heap */
/* Isolated VirtualAlloc-backed process heap with Windows LFH segregated small-size-class slabs
 * (<= 16 KiB) plus boundary-tag xheap backend (> 16 KiB and private HeapCreate heaps).
 * As on Windows, the CRT heap, the process heap, LocalAlloc/GlobalAlloc and CoTaskMemAlloc all
 * share the process heap (so mixing free()/HeapFree/LocalFree works), while staying completely
 * isolated from host glibc malloc() and Titania's internal C++ allocations.
 * Small blocks (<= 16 KiB) on the process heap come from dedicated 64 KiB VirtualAlloc slabs
 * serving a single size class each (never splitting a freed multi-KiB chunk into small objects).
 * Blocks carry a 16-byte header [..., requested_size, magic] before the 16-byte-aligned user
 * pointer (magic = heap_magic(p) for LFH slots, xheap_magic(p) for xheap chunks). A legacy
 * host glibc pointer (HEAP_GLIBC) is still recognized in classify/free/size/realloc for compatibility. */
#define HEAP_ZERO_MEMORY 0x8
#define HEAP_REALLOC_IN_PLACE_ONLY 0x10
#define TT_AI inline __attribute__((always_inline))
#define TT_NOSP __attribute__((no_stack_protector))
extern __attribute__((visibility("hidden"))) bool tt_proton_heap_zero;   /* (hidden: no way through the GOT on i386) */
extern bool tt_proton_force_laa;
static TT_AI size_t heap_magic(const void *user) { return (size_t)0x48434C4E5449544Eull ^ (size_t)(uintptr_t)user; }
static inline void *heap_alloc(size_t n, bool zero, size_t room = 0);
uintptr_t tt_vm_place_top(void);   /* kernel32_vm.cpp */
static inline void heap_zero(void *p, size_t n)
{
    if (!n) return;
#ifdef __i386__
    /* GCC -march=i686 lowers memset() to slow scalar rep stosl; call glibc's vectorized memset for large buffers. */
    if (n >= 256) {
        void *(*fn)(void *, int, size_t) = memset;
        __asm__("" : "+r"(fn));
        fn(p, 0, n);
        return;
    }
#endif
    memset(p, 0, n);
}
static WINAPI __attribute__((noinline, cold)) void ms_heap_zero(void *p, size_t n) { heap_zero(p, n); }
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
    __asm__ goto("1: mov %1, %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=r"(v) : "m"(*a) : "memory" : fault);
#ifdef __SANITIZE_THREAD__
    v = __atomic_load_n(a, __ATOMIC_ACQUIRE);
#endif
    *out = v;
    return true;
fault:
    return false;
}
/* the word at a can be read and is v: that needs no register for it */
static TT_AI bool peek_is(const size_t *a, size_t v)
{
#ifdef __SANITIZE_THREAD__
    size_t w;
    return peek_inline(a, &w) && w == v;
#endif
    __asm__ goto("1: cmp %0, %1\n\tjne %l[no]\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[no] - .\n.popsection\n"
                 : : "r"(v), "m"(*a) : "cc", "memory" : no);
    return true;
no:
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
#define HEAP_GROWABLE_ 0x2
#define HEAP_DEBUG_FLAGS_ 0x40000060u   /* TAIL_CHECKING | FREE_CHECKING | VALIDATE_PARAMETERS */
struct xheap;
struct lfh_slab;
struct lfh_state;
struct nt_heap_entry { uintptr_t w[2]; };
struct nt_heap_hdr {
    nt_heap_entry Entry;
    ULONG SegmentSignature;
    ULONG SegmentFlags;
    LIST_ENTRY SegmentListEntry;
    void *Heap;
    void *BaseAddress;
    ULONG NumberOfPages;
    TT_PAD64(pad_seg0)
    void *FirstEntry;
    void *LastValidEntry;
    ULONG NumberOfUnCommittedPages;
    ULONG NumberOfUnCommittedRanges;
    USHORT SegmentAllocatorBackTraceIndex;
    USHORT Reserved;
    TT_PAD64(pad_seg1)
    LIST_ENTRY UCRSegmentList;
    ULONG Flags;
    ULONG ForceFlags;
    ULONG CompatibilityFlags;
    ULONG EncodeFlagMask;
    nt_heap_entry Encoding;
    ULONG Interceptor;
    ULONG VirtualMemoryThreshold;
    ULONG Signature;
    TT_PAD64(pad_hdr0)
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T TotalFreeSize;
    SIZE_T MaximumAllocationSize;
    USHORT ProcessHeapsListIndex;
    USHORT HeaderValidateLength;
    TT_PAD64(pad_hdr1)
    void *HeaderValidateCopy;
    USHORT NextAvailableTagIndex;
    USHORT MaximumTagIndex;
    TT_PAD64(pad_hdr2)
    void *TagEntries;
    LIST_ENTRY UCRList;
    ULONG_PTR AlignRound;
    ULONG_PTR AlignMask;
    LIST_ENTRY VirtualAllocdBlocks;
    LIST_ENTRY SegmentList;
    USHORT AllocatorBackTraceIndex;
    USHORT pad_hdr3;
    ULONG NonDedicatedListLength;
    void *BlocksIndex;
    void *UCRIndex;
    void *PseudoTagEntries;
    LIST_ENTRY FreeLists;
    void *LockVariable;
    void *CommitRoutine;
    void *StackTraceInitVar;
    SIZE_T CommitLimitData[4];
    void *FrontEndHeap;
    USHORT FrontHeapLockCount;
    uint8_t FrontEndHeapType;
    uint8_t RequestedFrontEndHeapType;
    TT_PAD64(pad_hdr4)
};
static_assert(offsetof(nt_heap_hdr, SegmentSignature) == (TT_64 ? 0x10 : 0x08), "_HEAP.SegmentSignature");
static_assert(offsetof(nt_heap_hdr, SegmentListEntry) == (TT_64 ? 0x18 : 0x10), "_HEAP.SegmentListEntry");
static_assert(offsetof(nt_heap_hdr, Heap) == (TT_64 ? 0x28 : 0x18), "_HEAP.Heap");
static_assert(offsetof(nt_heap_hdr, BaseAddress) == (TT_64 ? 0x30 : 0x1C), "_HEAP.BaseAddress");
static_assert(offsetof(nt_heap_hdr, Flags) == (TT_64 ? 0x70 : 0x40), "_HEAP.Flags");
static_assert(offsetof(nt_heap_hdr, ForceFlags) == (TT_64 ? 0x74 : 0x44), "_HEAP.ForceFlags");
static_assert(offsetof(nt_heap_hdr, EncodeFlagMask) == (TT_64 ? 0x7C : 0x4C), "_HEAP.EncodeFlagMask");
static_assert(offsetof(nt_heap_hdr, Encoding) == (TT_64 ? 0x80 : 0x50), "_HEAP.Encoding");
static_assert(offsetof(nt_heap_hdr, VirtualMemoryThreshold) == (TT_64 ? 0x94 : 0x5C), "_HEAP.VirtualMemoryThreshold");
static_assert(offsetof(nt_heap_hdr, Signature) == (TT_64 ? 0x98 : 0x60), "_HEAP.Signature");
static_assert(offsetof(nt_heap_hdr, ProcessHeapsListIndex) == (TT_64 ? 0xD0 : 0x7C), "_HEAP.ProcessHeapsListIndex");
static_assert(offsetof(nt_heap_hdr, VirtualAllocdBlocks) == (TT_64 ? 0x110 : 0x9C), "_HEAP.VirtualAllocdBlocks");
static_assert(offsetof(nt_heap_hdr, SegmentList) == (TT_64 ? 0x120 : 0xA4), "_HEAP.SegmentList");
static_assert(offsetof(nt_heap_hdr, FreeLists) == (TT_64 ? 0x150 : 0xC0), "_HEAP.FreeLists");
static_assert(offsetof(nt_heap_hdr, FrontEndHeapType) == (TT_64 ? 0x1A2 : 0xEA), "_HEAP.FrontEndHeapType");
/* A segment. In the runtime's memory but for the heap's first (seg0, in the heap's header): blocks of the program lie on every page
 * of a segment, and it may write-protect them (bug: the next segment's link was written there under the heap's lock: the process
 * ended) */
struct xseg { xseg *next, *prev, *next_roomy; uint8_t *base; size_t size, reserved; uint16_t hdr_off; uint8_t committing; unsigned gen; };   /* gen: its heap's number (xh_keep) */
struct xvblk { xheap *heap; size_t csize, n, magic; };   /* a big block's own segment starts with one */
#ifdef __x86_64__
/* Compact 8-byte x64 xchunk header [meta] at 8 mod 16 (user ptr p = c + 8 is 16B-aligned),
 * matching Windows x64 _HEAP_ENTRY effective 8-byte overhead:
 *   free (XH_INUSE=0):          meta = csize | flags; [1]=nextf (8 mod 16), [2]=prevf, end[-1]=csize.
 *   in-use normal (XH_VBLK=0):  meta = (flags(4) | (csize>>4)(17) | slack(11) | XH_LIVE(1) | (heap>>16)(31)) ^ xchunk_tag(c);
 *                               XH_LIVE=0 when freed into fast/tcache ([1]=fast_next).
 *   in-use vblk (XH_VBLK=1):    meta = (flags | XH_INUSE | XH_VBLK | XH_LIVE) ^ xchunk_tag(c);
 *                               the xvblk at c - 0xB8 has heap, csize, n, magic. */
struct xchunk { size_t size; };
#else
/* Compact 8-byte i386 xchunk header [size, meta] at 0 mod 8 (user ptr p = c + 8 is 8B-aligned),
 * matching Windows x86 _HEAP_ENTRY 8-byte overhead and 8-byte granularity:
 *   free (XH_INUSE=0):          size = csize | (flags & 7); [1]=nextf (0 mod 8), [2]=prevf, end[-1]=csize (XMIN=16).
 *   in-use normal (XH_VBLK=0):  size = (flags(4) | (csize>>3)(18)) ^ xchunk_tag0(c);
 *                               meta = (XH_LIVE(1) | slack(15) | (heap>>16)(16)) ^ xchunk_tag1(c);
 *                               XH_LIVE=0 when freed into fast/tcache ([2]=fast_next inside user area).
 *   in-use vblk (XH_VBLK=1):    size = (flags | XH_INUSE | XH_VBLK) ^ xchunk_tag0(c);
 *                               meta = (XH_LIVE | 2) ^ xchunk_tag1(c);
 *                               the xvblk at c - 0x58 has heap, csize, n, magic. */
struct xchunk { size_t size; size_t meta; };
#endif
static const size_t XNBINS = 64 + 16 * (sizeof(size_t) == 8 ? 38 : 23), XMAPW = (XNBINS + 63) / 64;
struct xh_bins {
    uint64_t map[XMAPW];
    xchunk *bins[XNBINS];
    size_t bin_max[XNBINS];            /* upper bound on largest free chunk size in bin b (0 when empty) */
};
struct xseg_at { uintptr_t base; xseg *s; };
/* (h->lock is a no-suspend region like Titania's other plain mutexes: pthread_mutex_lock is tt_mutex_lock_ns,
 * titania.h; SuspendThread never stops a thread holding it. HeapLock takes it with the plain functions:
 * the program holds it across calls) */
struct xheap {
    nt_heap_hdr hdr;                   /* Win11 26100 _HEAP prefix at offset 0 for raw-memory readers */
    size_t keep;
    size_t next_grow;
    typedef NTSTATUS (WINAPI *commit_routine_t)(void *base, void **addr, SIZE_T *size);
    commit_routine_t commit_routine;   /* RtlCreateHeap RTL_HEAP_PARAMETERS.CommitRoutine */
    xheap *next_heap, *prev_heap;      /* every private heap, oldest first (GetProcessHeaps), under heaps_lock */
    /* Read-mostly fast-path cache line (H35-CONT-12): isolated from lock/inner and atomic offlock */
    size_t sig;
    lfh_state *lfh;                    /* non-NULL on the process heap: Windows LFH segregated small-size-class slabs */
    pthread_t owner;                   /* HeapLock holder (written only on HeapLock/HeapUnlock) */
    size_t fast_limit;                 /* read-only after init: completes fast-path line on x64 before lock */
    unsigned gen;                      /* this heap's number: a thread cache of a heap gone before is dropped */
    DWORD flags;
    bool fixed;
    bool is_process;
    bool external_base;                /* caller supplied HeapBase: do not VirtualFree on destroy */
    bool lfh_on;                       /* private heap: HeapQueryInformation says LFH (asked for, or lfh_auto_note) */
#if !TT_64
    uint8_t pad_fast_line_[36];        /* isolate fast-path line (256..284) from lock (320) on i386 */
#endif
    pthread_mutex_t lock;
    unsigned locks;                    /* HeapLock recursion count */
    uint16_t waits;                    /* times a call had to wait for the lock, up to XTB_WAITS */
    BYTE walk_seg_idx;
    uint8_t owner_in;                  /* active XH_OWNED fast-path depth by HeapLock holder */
    xseg *walk_seg;                    /* cached segment for O(1) HeapWalk stepping (cleared on xseg add/unlink), with walk_seg_idx */
    pthread_mutex_t inner;             /* while a thread holds the heap by HeapLock: its calls and the ones that pass it (heap_noser) */
    xseg seg0;                         /* (its prev: the last segment, NULL: itself) */
    xseg *dead_segs;                   /* empty extra segments unlinked under h->lock, VirtualFree'd after unlock */
    lfh_slab *dead_lfh_slabs;          /* unlinked empty LFH slabs queued under h->lock, VirtualFree'd after unlock */
    unsigned lfh_class, lfh_run;       /* lfh_auto_note: the last small size class and its run of allocations */
    ssize_t fast_room, fast_max;       /* the fast lists hold fast_max - fast_room bytes. fast_max 0: they take no more (xh_fast_full) */
    size_t fast_again;                 /* bytes of small blocks allocated since fast lists were full */
    uint32_t offlock;                  /* bits 0..30: active off-lock ops pinning h against xheap_destroy; bit 31: XH_DYING */
    xchunk *given;                     /* chunks thread caches gave back: a chain pushed without the lock, taken in under it */
    xseg_at *segs;                     /* the extra segments by address, in the runtime's memory */
    unsigned nsegs, segs_cap;
    xseg *spare;
    xseg *roomy;                       /* the segments with pages that are only reserved, by next_roomy, oldest first; no big block's */
    xh_bins *lbin;                     /* segregated free bins + bitmap + per-bin max size (host memory) */
    xchunk *fast[64];                  /* freed small chunks by size (16-byte classes): still "in use", magic 0 */
};
static constexpr uint32_t XH_DYING = 0x80000000u;
struct xh_commit_pin { xheap *h; bool destroyed; xh_commit_pin *next; };
static pthread_mutex_t xh_pin_lock = PTHREAD_MUTEX_INITIALIZER;
static xh_commit_pin *xh_pins_head;
static xh_commit_pin *xh_pins_retired;
static void xh_drain_retired_pins();
TT_RETIRE_DRAIN_HOOK(g_xh_pins_drain_hook, xh_drain_retired_pins)
static void xh_repush_retired_pins(void *p)
{
    auto *list = static_cast<xh_commit_pin *>(p);
    if (!list) return;
    xh_commit_pin *tail = list;
    while (tail->next) tail = tail->next;
    {
        tt::PlainLock lk(xh_pin_lock);
        tail->next = xh_pins_retired;
        __atomic_store_n(&xh_pins_retired, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_xh_pins_drain_hook);
}
static void xh_drain_retired_pins()
{
    if (__builtin_expect(!__atomic_load_n(&xh_pins_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_xh_pins_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, xh_repush_retired_pins, /*at_end=*/true);
    xh_commit_pin *list = NULL;
    {
        tt::NoStop ns;
        tt::PlainLock lk(xh_pin_lock);
        list = xh_pins_retired;
        __atomic_store_n(&xh_pins_retired, (xh_commit_pin *)NULL, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        xh_commit_pin *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            repush.held(list);
            cur->next = NULL;
        }
        free(cur);
    }
    repush.end();
}
static_assert(offsetof(xheap, sig) / 64 == offsetof(xheap, lfh) / 64 &&
              offsetof(xheap, lfh) / 64 == offsetof(xheap, owner) / 64 &&
              offsetof(xheap, lfh) / 64 == offsetof(xheap, gen) / 64 &&
              offsetof(xheap, is_process) / 64 == offsetof(xheap, gen) / 64 &&
              offsetof(xheap, is_process) / 64 != offsetof(xheap, lock) / 64 &&
              offsetof(xheap, is_process) / 64 != offsetof(xheap, offlock) / 64 &&
              offsetof(xheap, lock) / 64 != offsetof(xheap, offlock) / 64,
              "xheap fast-path read-mostly line isolated from lock and offlock");
static const size_t XW = sizeof(size_t);
static const size_t XALIGN = 2 * sizeof(void *);
static const unsigned XSHIFT = sizeof(void *) == 8 ? 4u : 3u;
static const size_t XFAST_MAX = 64u * XALIGN;
static const size_t XH_INUSE = 1, XH_PINUSE = 2, XH_FIRST = 4, XH_VBLK = 8, XH_FLAGS = 15;
#ifdef __x86_64__
static const size_t XHDR = 8;                              /* [meta]: 8B header at 8 mod 16 -> user ptr 16B-aligned */
static const size_t XMIN = 32;                             /* free chunk: [meta, nextf, prevf, footer] = 32B */
static const size_t XSEG = 88;                             /* where the first chunk of an extra segment is: 8 mod 16 */
static const size_t XFENCE = 8, XSEG_MIN = 1u << 20;
static const size_t XHEAP_HDR = (((sizeof(xheap) + XW + 7) & ~(size_t)15) + 8);
static const size_t XFREE_HDR = 24;                        /* c(8 mod 16) + 24 -> 16B-aligned lpData for HeapWalk */
static const size_t XVBLK_OFF = 0xB8u;
static const size_t XH_LIVE = (size_t)1u << 32;
#else
static const size_t XHDR = 8;                              /* [size, meta]: 8B header at 0 mod 8 -> user ptr 8B-aligned */
static const size_t XMIN = 16;                             /* free chunk: [size, nextf, prevf, footer] = 16B */
static const size_t XSEG = 40;                             /* where the first chunk of an extra segment is: 0 mod 8 */
static const size_t XFENCE = 8, XSEG_MIN = 1u << 20;
static const size_t XHEAP_HDR = (sizeof(xheap) + XW + 7) & ~(size_t)7;
static const size_t XFREE_HDR = 16;                        /* c + 16 = c + XHDR + 2*sizeof(void*) for HeapWalk */
static const size_t XVBLK_OFF = 0x58u;                     /* 0x58 + 8 = 0x60: 0x20-aligned with 0x20 bit set */
static const size_t XH_LIVE = 1u;
#endif
static const size_t XFIXED_MAX = sizeof(void *) == 8 ? 0xFE000 : 0x7F000;   /* a fixed-size heap's blocks: "slightly less" than 1 MiB / 512 KiB */
static_assert(offsetof(xheap, hdr) == 0 && sizeof(xvblk) + XW <= XVBLK_OFF && sizeof(xchunk) <= XFENCE &&
              XHEAP_HDR < 0x1000 && XHEAP_HDR + XFENCE + XMIN <= 0x400 * sizeof(void *) &&
              ((XHEAP_HDR + XFENCE) & (XALIGN - 1)) == 0 && ((XSEG + XFENCE) & (XALIGN - 1)) == 0 &&
              ((XHEAP_HDR + XHDR) & (XALIGN - 1)) == 0 && ((XSEG + XHDR) & (XALIGN - 1)) == 0 &&
              ((XVBLK_OFF + XHDR) & (8 * sizeof(void *) - 1)) == 0 && ((XVBLK_OFF + XHDR) & (8 * sizeof(void *))) != 0,
              "segment layout");
static_assert(XHEAP_HDR + XFENCE + 2 * XHDR <= 0x400 + 0x100 * sizeof(void *), "a fixed heap has room for the block that fits on Windows (wave_1237)");
static inline size_t xheap_magic(const void *user) { return heap_magic(user) ^ (size_t)0x58484541ul; }
static inline size_t xheap_sig(const xheap *h) { return (size_t)0x5054484541504853ull ^ (size_t)(uintptr_t)h; }
static inline xchunk *xh_chunk(const void *user) { return (xchunk *)((uint8_t *)user - XHDR); }
static inline size_t &xh_word(xchunk *c, size_t i) { return ((size_t *)c)[i]; }
static inline xvblk *xh_vblk(const xchunk *c) { return (xvblk *)((uint8_t *)c - XVBLK_OFF); }
static inline bool xh_page_same(const void *a, const void *b) { return (((uintptr_t)a ^ (uintptr_t)b) & ~(uintptr_t)4095u) == 0; }
static inline bool xh_peek_ptr(xchunk *const *a, xchunk **out)
{
    size_t w = 0;
    if (!peek_inline((const size_t *)a, &w)) return false;
    *out = (xchunk *)(uintptr_t)w;
    return true;
}
/* Fault-safe atomic chunk header operations via tt_peek_table (zero extra cost when writable;
 * prevents tt_host_fault_fatal when a guest write-protects a heap page under h->lock). */
static inline bool xh_try_or_size(xchunk *c, size_t f)
{
#ifdef __SANITIZE_THREAD__
    if (!tt_touch_write_byte(&c->size)) return false;
    __atomic_fetch_or(&c->size, f, __ATOMIC_RELAXED);
    return true;
#else
    __asm__ goto("1: lock or %1, %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "+m"(c->size) : "r"(f) : "cc", "memory" : fault);
    return true;
fault:
    return false;
#endif
}
static inline bool xh_try_and_size(xchunk *c, size_t m)
{
#ifdef __SANITIZE_THREAD__
    if (!tt_touch_write_byte(&c->size)) return false;
    __atomic_fetch_and(&c->size, m, __ATOMIC_RELAXED);
    return true;
#else
    __asm__ goto("1: lock and %1, %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "+m"(c->size) : "r"(m) : "cc", "memory" : fault);
    return true;
fault:
    return false;
#endif
}
/* Fault-safe CAS: 1 = swapped, 0 = mismatch (*exp updated), -1 = write fault. */
static inline int xh_try_cas(size_t *a, size_t *exp, size_t des)
{
#ifdef __SANITIZE_THREAD__
    if (!tt_touch_write_byte(a)) return -1;
    return __atomic_compare_exchange_n(a, exp, des, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 1 : 0;
#else
    bool ok;
    __asm__ goto("1: lock cmpxchg %3, %1\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=@ccz"(ok), "+m"(*a), "+a"(*exp)
                 : "r"(des)
                 : "cc", "memory"
                 : fault);
    return ok ? 1 : 0;
fault:
    return -1;
#endif
}
#ifdef __x86_64__
static inline size_t xchunk_tag(const xchunk *c) { return ((((uintptr_t)c * 0x9E3779B97F4A7C15ull) ^ 0x5848454100000000ull) & ~(size_t)0xFu); }
static inline xchunk *&xh_nextf(xchunk *c) { return ((xchunk **)c)[1]; }      /* free in bin: next chunk (8 mod 16) */
static inline xchunk *&xh_prevf(xchunk *c) { return ((xchunk **)c)[2]; }      /* free in bin: prev chunk */
static inline xchunk *&xh_fast_next(xchunk *c) { return ((xchunk **)c)[1]; }  /* fast/tcache/given: inside user area */
static TT_AI size_t xh_used_csize(const xchunk *c, size_t m)   /* m: its header, with XH_INUSE */
{
    if (m & XH_VBLK) return xh_vblk(c)->csize;
    size_t d = m ^ xchunk_tag(c);
    return ((d >> 4) & 0x1FFFFu) << 4;
}
static TT_AI size_t xh_csize(const xchunk *c)
{
    size_t m = __atomic_load_n(&c->size, __ATOMIC_RELAXED);
    return m & XH_INUSE ? xh_used_csize(c, m) : m & ~XH_FLAGS;
}
static inline void xh_set_size(xchunk *c, size_t v) { __atomic_store_n(&c->size, v, __ATOMIC_RELAXED); }
static inline void xh_set_fence(xchunk *f, size_t fl) { (void)tt_poke(&f->size, (fl | XH_INUSE) ^ xchunk_tag(f)); }
static inline bool xh_try_clear_live(xchunk *c)
{
    size_t tag = xchunk_tag(c);
    size_t cur = __atomic_load_n(&c->size, __ATOMIC_ACQUIRE);
    for (;;) {
        size_t d = cur ^ tag;
        if ((d & (XH_INUSE | XH_LIVE)) != (XH_INUSE | XH_LIVE)) return false;
        if (__atomic_compare_exchange_n(&c->size, &cur, (d & ~XH_LIVE) ^ tag, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
    }
}
static inline bool xh_peek_sizes(const void *p, size_t *user_sz, size_t *chunk_sz, size_t *raw_size)
{
    const xchunk *c = xh_chunk(p);
    size_t m = 0;
    if (!peek_inline(&c->size, &m)) return false;
    if (raw_size) *raw_size = m;
    if (m & XH_VBLK) {
        if (!peek_inline(&xh_vblk(c)->n, user_sz)) return false;
        if (chunk_sz && !peek_inline(&xh_vblk(c)->csize, chunk_sz)) return false;
        return true;
    }
    size_t d = m ^ xchunk_tag(c);
    size_t csz = ((d >> 4) & 0x1FFFFu) << 4;
    size_t slack = (d >> 21) & 0x7FFu;
    *user_sz = csz > slack ? csz - slack : 0;
    if (chunk_sz) *chunk_sz = (m & XH_INUSE) ? csz : (m & ~XH_FLAGS);
    return true;
}
static inline size_t xh_user_size(const void *p)
{
    const xchunk *c = xh_chunk(p);
    size_t m = __atomic_load_n(&c->size, __ATOMIC_RELAXED);
    if (m & XH_VBLK) return xh_vblk(c)->n;
    size_t d = m ^ xchunk_tag(c);
    size_t csz = ((d >> 4) & 0x1FFFFu) << 4;
    size_t slack = (d >> 21) & 0x7FFu;
    return csz > slack ? csz - slack : 0;
}
static inline void xh_set_user_size(void *p, size_t n)
{
    xchunk *c = xh_chunk(p);
    size_t tag = xchunk_tag(c);
    size_t cur = __atomic_load_n(&c->size, __ATOMIC_RELAXED);
    if (cur & XH_VBLK) { xh_vblk(c)->n = n; return; }
    for (;;) {
        size_t d = cur ^ tag;
        size_t csz = ((d >> 4) & 0x1FFFFu) << 4;
        size_t slack = csz > n ? csz - n : 0;
        size_t nd = (d & ~((size_t)0x7FFu << 21)) | ((slack & 0x7FFu) << 21);
        if (__atomic_compare_exchange_n(&c->size, &cur, nd ^ tag, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
    }
}
static inline bool xh_set_inuse_safe(xchunk *c, size_t csz, size_t n, xheap *h, bool is_vblk)
{
    size_t cur = 0;
    if (!peek_inline(&c->size, &cur)) return false;
    size_t fl = cur & (XH_PINUSE | XH_FIRST);
    if (is_vblk) {
        xvblk *v = xh_vblk(c);
        if (!tt_poke(&v->heap, h) || !tt_poke(&v->csize, csz) || !tt_poke(&v->n, n)
            || !tt_poke(&v->magic, xheap_magic((uint8_t *)c + XHDR)))
            return false;
        return tt_poke(&c->size, (fl | XH_INUSE | XH_VBLK | XH_LIVE) ^ xchunk_tag(c));
    }
    size_t slack = csz > n ? csz - n : 0;
    size_t raw = fl | XH_INUSE | (((csz >> 4) & 0x1FFFFu) << 4) | ((slack & 0x7FFu) << 21) | XH_LIVE | (((uintptr_t)h >> 16) << 33);
    return tt_poke(&c->size, raw ^ xchunk_tag(c));
}
static inline bool xh_revive_safe(xchunk *c, size_t n)
{
    size_t tag = xchunk_tag(c), cur = 0;
    if (!peek_inline(&c->size, &cur)) return false;
    for (;;) {
        size_t d = cur ^ tag;
        size_t csz = ((d >> 4) & 0x1FFFFu) << 4;
        size_t slack = csz > n ? csz - n : 0;
        size_t nd = (d & ~((size_t)0x7FFu << 21)) | ((slack & 0x7FFu) << 21) | XH_LIVE;
        int r = xh_try_cas(&c->size, &cur, nd ^ tag);
        if (r != 0) return r > 0;
    }
}
static inline int xh_try_clear_live_safe(xchunk *c)   /* 1 = cleared, 0 = not live, -1 = write fault, -2 = read fault */
{
    size_t tag = xchunk_tag(c), cur = 0;
    if (!peek_inline(&c->size, &cur)) return -2;
    for (;;) {
        size_t d = cur ^ tag;
        if ((d & (XH_INUSE | XH_LIVE)) != (XH_INUSE | XH_LIVE)) return 0;
        int r = xh_try_cas(&c->size, &cur, (d & ~XH_LIVE) ^ tag);
        if (r != 0) return r;
    }
}
static inline bool xh_peek_csize(const xchunk *c, size_t *m_out, size_t *sz_out)
{
    size_t m = 0;
    if (!peek_inline(&c->size, &m)) return false;
    size_t sz;
    if (m & XH_INUSE) {
        if (m & XH_VBLK) {
            if (!peek_inline(&xh_vblk(c)->csize, &sz)) return false;
        } else {
            sz = (((m ^ xchunk_tag(c)) >> 4) & 0x1FFFFu) << 4;
        }
    } else {
        sz = m & ~(XALIGN - 1);
    }
    if (m_out) *m_out = m;
    if (sz_out) *sz_out = sz;
    return true;
}
static inline bool xh_peek_live(const xchunk *c, bool *live_out)
{
    size_t m = 0;
    if (!peek_inline(&c->size, &m)) return false;
    *live_out = (m & XH_INUSE) && ((m ^ xchunk_tag(c)) & XH_LIVE);
    return true;
}
static inline bool xh_peek_user_size(const void *p, size_t *sz_out)
{
    const xchunk *c = xh_chunk(p);
    size_t m = 0;
    if (!peek_inline(&c->size, &m)) return false;
    if (m & XH_VBLK) return peek_inline(&xh_vblk(c)->n, sz_out);
    size_t d = m ^ xchunk_tag(c);
    size_t csz = ((d >> 4) & 0x1FFFFu) << 4;
    size_t slack = (d >> 21) & 0x7FFu;
    *sz_out = csz > slack ? csz - slack : 0;
    return true;
}
static inline bool xh_set_user_size_safe(void *p, size_t n)
{
    xchunk *c = xh_chunk(p);
    size_t tag = xchunk_tag(c), cur = 0;
    if (!peek_inline(&c->size, &cur)) return false;
    if (cur & XH_VBLK) return tt_poke(&xh_vblk(c)->n, n);
    for (;;) {
        size_t d = cur ^ tag;
        size_t csz = ((d >> 4) & 0x1FFFFu) << 4;
        size_t slack = csz > n ? csz - n : 0;
        size_t nd = (d & ~((size_t)0x7FFu << 21)) | ((slack & 0x7FFu) << 21);
        int r = xh_try_cas(&c->size, &cur, nd ^ tag);
        if (r != 0) return r > 0;
    }
}
static inline bool xh_peek_chunk_heap_raw(const xchunk *c, xheap **h_out)
{
    size_t m = 0;
    if (!peek_inline(&c->size, &m)) return false;
    if (!(m & XH_INUSE)) { *h_out = NULL; return true; }
    if (m & XH_VBLK) {
        size_t hw = 0;
        if (!peek_inline((const size_t *)&xh_vblk(c)->heap, &hw)) return false;
        *h_out = (xheap *)(uintptr_t)hw;
        return true;
    }
    *h_out = (xheap *)(((m ^ xchunk_tag(c)) >> 33) << 16);
    return true;
}
#else
static inline size_t xchunk_tag0(const xchunk *c) { return ((((uintptr_t)c * 0x9E3779B1u) ^ 0x58484540u) & ~(size_t)0xFu); }
static inline size_t xchunk_tag1(const xchunk *c) { return (((uintptr_t)c * 0x85EBCA6Bu) ^ 0x41504853u); }
static inline xchunk *&xh_nextf(xchunk *c) { return ((xchunk **)c)[1]; }      /* free in bin: next chunk (0 mod 8) */
static inline xchunk *&xh_prevf(xchunk *c) { return ((xchunk **)c)[2]; }      /* free in bin: prev chunk */
static inline xchunk *&xh_fast_next(xchunk *c) { return ((xchunk **)c)[2]; }  /* fast/tcache/given: inside user area */
static TT_AI size_t xh_used_csize(const xchunk *c, size_t m)   /* m: its header, with XH_INUSE */
{
    if (m & XH_VBLK) return xh_vblk(c)->csize;
    size_t d = m ^ xchunk_tag0(c);
    return ((d >> 4) & 0x3FFFFu) << 3;
}
static TT_AI size_t xh_csize(const xchunk *c)
{
    size_t m = __atomic_load_n(&c->size, __ATOMIC_RELAXED);
    return m & XH_INUSE ? xh_used_csize(c, m) : m & ~(size_t)7u;
}
static inline void xh_set_size(xchunk *c, size_t v) { __atomic_store_n(&c->size, v, __ATOMIC_RELAXED); }
static inline void xh_set_fence(xchunk *f, size_t fl) { (void)tt_poke(&f->size, (fl | XH_INUSE) ^ xchunk_tag0(f)); }
static inline bool xh_try_clear_live(xchunk *c)
{
    if (!(__atomic_load_n(&c->size, __ATOMIC_RELAXED) & XH_INUSE)) return false;
    size_t tag1 = xchunk_tag1(c);
    size_t cur = __atomic_load_n(&c->meta, __ATOMIC_ACQUIRE);
    for (;;) {
        size_t d = cur ^ tag1;
        if (!(d & XH_LIVE)) return false;
        if (__atomic_compare_exchange_n(&c->meta, &cur, (d & ~XH_LIVE) ^ tag1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
    }
}
static inline bool xh_peek_sizes(const void *p, size_t *user_sz, size_t *chunk_sz, size_t *raw_size)
{
    const xchunk *c = xh_chunk(p);
    size_t m0 = 0;
    if (!peek_inline(&c->size, &m0)) return false;
    if (raw_size) *raw_size = m0;
    if (m0 & XH_VBLK) {
        if (!peek_inline(&xh_vblk(c)->n, user_sz)) return false;
        if (chunk_sz && !peek_inline(&xh_vblk(c)->csize, chunk_sz)) return false;
        return true;
    }
    size_t m1 = 0;
    if (!peek_inline(&c->meta, &m1)) return false;
    size_t csz = (((m0 ^ xchunk_tag0(c)) >> 4) & 0x3FFFFu) << 3;
    size_t slack = ((m1 ^ xchunk_tag1(c)) >> 1) & 0x7FFFu;
    *user_sz = csz > slack ? csz - slack : 0;
    if (chunk_sz) *chunk_sz = (m0 & XH_INUSE) ? csz : (m0 & ~(size_t)7u);
    return true;
}
static inline size_t xh_user_size(const void *p)
{
    const xchunk *c = xh_chunk(p);
    size_t m0 = __atomic_load_n(&c->size, __ATOMIC_RELAXED);
    if (m0 & XH_VBLK) return xh_vblk(c)->n;
    size_t csz = (((m0 ^ xchunk_tag0(c)) >> 4) & 0x3FFFFu) << 3;
    size_t slack = ((__atomic_load_n(&c->meta, __ATOMIC_RELAXED) ^ xchunk_tag1(c)) >> 1) & 0x7FFFu;
    return csz > slack ? csz - slack : 0;
}
static inline void xh_set_user_size(void *p, size_t n)
{
    xchunk *c = xh_chunk(p);
    size_t m0 = __atomic_load_n(&c->size, __ATOMIC_RELAXED);
    if (m0 & XH_VBLK) { xh_vblk(c)->n = n; return; }
    size_t csz = (((m0 ^ xchunk_tag0(c)) >> 4) & 0x3FFFFu) << 3;
    size_t slack = csz > n ? csz - n : 0;
    size_t tag1 = xchunk_tag1(c);
    size_t cur = __atomic_load_n(&c->meta, __ATOMIC_RELAXED);
    for (;;) {
        size_t d = cur ^ tag1;
        size_t nd = (d & ~((size_t)0x7FFFu << 1)) | ((slack & 0x7FFFu) << 1);
        if (__atomic_compare_exchange_n(&c->meta, &cur, nd ^ tag1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
    }
}
static inline bool xh_set_inuse_safe(xchunk *c, size_t csz, size_t n, xheap *h, bool is_vblk)
{
    size_t cur0 = 0;
    if (!peek_inline(&c->size, &cur0)) return false;
    size_t fl = cur0 & (XH_PINUSE | XH_FIRST);
    if (is_vblk) {
        xvblk *v = xh_vblk(c);
        if (!tt_poke(&v->heap, h) || !tt_poke(&v->csize, csz) || !tt_poke(&v->n, n)
            || !tt_poke(&v->magic, xheap_magic((uint8_t *)c + XHDR)))
            return false;
        return tt_poke(&c->size, (fl | XH_INUSE | XH_VBLK) ^ xchunk_tag0(c))
            && tt_poke(&c->meta, (XH_LIVE | 2u) ^ xchunk_tag1(c));
    }
    size_t slack = csz > n ? csz - n : 0;
    size_t raw0 = fl | XH_INUSE | (((csz >> 3) & 0x3FFFFu) << 4);
    size_t raw1 = XH_LIVE | ((slack & 0x7FFFu) << 1) | (((uintptr_t)h >> 16) << 16);
    return tt_poke(&c->size, raw0 ^ xchunk_tag0(c)) && tt_poke(&c->meta, raw1 ^ xchunk_tag1(c));
}
static inline bool xh_peek_csize(const xchunk *c, size_t *m_out, size_t *sz_out)
{
    size_t m = 0;
    if (!peek_inline(&c->size, &m)) return false;
    size_t sz;
    if (m & XH_INUSE) {
        if (m & XH_VBLK) {
            if (!peek_inline(&xh_vblk(c)->csize, &sz)) return false;
        } else {
            sz = (((m ^ xchunk_tag0(c)) >> 4) & 0x3FFFFu) << 3;
        }
    } else {
        sz = m & ~(XALIGN - 1);
    }
    if (m_out) *m_out = m;
    if (sz_out) *sz_out = sz;
    return true;
}
static inline bool xh_revive_safe(xchunk *c, size_t n)
{
    size_t m0 = 0, csz = 0, cur = 0;
    if (!xh_peek_csize(c, &m0, &csz) || !peek_inline(&c->meta, &cur)) return false;
    size_t slack = csz > n ? csz - n : 0;
    size_t tag1 = xchunk_tag1(c);
    for (;;) {
        size_t d = cur ^ tag1;
        size_t nd = (d & ~(size_t)0xFFFFu) | ((slack & 0x7FFFu) << 1) | XH_LIVE;
        int r = xh_try_cas(&c->meta, &cur, nd ^ tag1);
        if (r != 0) return r > 0;
    }
}
static inline int xh_try_clear_live_safe(xchunk *c)   /* 1 = cleared, 0 = not live, -1 = write fault, -2 = read fault */
{
    size_t m0 = 0, cur = 0;
    if (!peek_inline(&c->size, &m0)) return -2;
    if (!(m0 & XH_INUSE)) return 0;
    size_t tag1 = xchunk_tag1(c);
    if (!peek_inline(&c->meta, &cur)) return -2;
    for (;;) {
        size_t d = cur ^ tag1;
        if (!(d & XH_LIVE)) return 0;
        int r = xh_try_cas(&c->meta, &cur, (d & ~XH_LIVE) ^ tag1);
        if (r != 0) return r;
    }
}
static inline bool xh_peek_live(const xchunk *c, bool *live_out)
{
    size_t m0 = 0, m1 = 0;
    if (!peek_inline(&c->size, &m0) || !peek_inline(&c->meta, &m1)) return false;
    *live_out = (m0 & XH_INUSE) && ((m1 ^ xchunk_tag1(c)) & XH_LIVE);
    return true;
}
static inline bool xh_peek_user_size(const void *p, size_t *sz_out)
{
    const xchunk *c = xh_chunk(p);
    size_t m0 = 0, m1 = 0;
    if (!peek_inline(&c->size, &m0)) return false;
    if (m0 & XH_VBLK) return peek_inline(&xh_vblk(c)->n, sz_out);
    if (!peek_inline(&c->meta, &m1)) return false;
    size_t csz = (((m0 ^ xchunk_tag0(c)) >> 4) & 0x3FFFFu) << 3;
    size_t slack = ((m1 ^ xchunk_tag1(c)) >> 1) & 0x7FFFu;
    *sz_out = csz > slack ? csz - slack : 0;
    return true;
}
static inline bool xh_set_user_size_safe(void *p, size_t n)
{
    xchunk *c = xh_chunk(p);
    size_t m0 = 0, cur = 0;
    if (!peek_inline(&c->size, &m0)) return false;
    if (m0 & XH_VBLK) return tt_poke(&xh_vblk(c)->n, n);
    size_t csz = (((m0 ^ xchunk_tag0(c)) >> 4) & 0x3FFFFu) << 3;
    size_t slack = csz > n ? csz - n : 0;
    size_t tag1 = xchunk_tag1(c);
    if (!peek_inline(&c->meta, &cur)) return false;
    for (;;) {
        size_t d = cur ^ tag1;
        size_t nd = (d & ~((size_t)0x7FFFu << 1)) | ((slack & 0x7FFFu) << 1);
        int r = xh_try_cas(&c->meta, &cur, nd ^ tag1);
        if (r != 0) return r > 0;
    }
}
static inline bool xh_peek_chunk_heap_raw(const xchunk *c, xheap **h_out)
{
    size_t m0 = 0, m1 = 0;
    if (!peek_inline(&c->size, &m0)) return false;
    if (!(m0 & XH_INUSE)) { *h_out = NULL; return true; }
    if (m0 & XH_VBLK) {
        size_t hw = 0;
        if (!peek_inline((const size_t *)&xh_vblk(c)->heap, &hw)) return false;
        *h_out = (xheap *)(uintptr_t)hw;
        return true;
    }
    if (!peek_inline(&c->meta, &m1)) return false;
    *h_out = (xheap *)(((m1 ^ xchunk_tag1(c)) >> 16) << 16);
    return true;
}
#endif
static inline bool xh_clear_inuse_for_release(xchunk *c)
{
    size_t m = 0, sz = 0;
    if (!xh_peek_csize(c, &m, &sz)) return false;
    return tt_poke(&c->size, sz | (m & (XH_PINUSE | XH_FIRST)));
}
static inline size_t xh_free_size(const xchunk *c) { return c->size & ~(XALIGN - 1); }   /* (one that lies in a bin) */
static inline xchunk *xh_next(xchunk *c) { return (xchunk *)((uint8_t *)c + xh_csize(c)); }
static inline xchunk *xh_prev(xchunk *c) { return (xchunk *)((uint8_t *)c - ((size_t *)c)[-1]); }   /* when !PINUSE */
static inline uint8_t *xh_seg_base(const xseg *s, const xheap *h) { return s == &h->seg0 ? (uint8_t *)h : s->base; }
static inline size_t xh_seg_hdr(const xseg *s, const xheap *h) { return s == &h->seg0 ? XHEAP_HDR : (s->hdr_off ? s->hdr_off : XSEG); }
static inline bool xh_seg_is_vblk(const xseg *s, const xheap *h) { return s != &h->seg0 && s->hdr_off && s->hdr_off != XSEG; }
static inline xchunk *xh_first(xseg *s, xheap *h) { return (xchunk *)(xh_seg_base(s, h) + xh_seg_hdr(s, h)); }
static inline xchunk *xh_fence(xseg *s, const xheap *h) { return (xchunk *)(xh_seg_base(s, h) + s->size - XFENCE); }
static xheap *g_process_heap;
static pthread_mutex_t ph_init_lock = PTHREAD_MUTEX_INITIALIZER;
static xheap *heaps_first, *heaps_last;   /* the private heaps, oldest first */
static pthread_mutex_t heaps_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned heaps_gen;
static uint32_t heaps_live;   /* with the process heap (written under heaps_lock) */
/* a heap handle (process heap or private heap): its 64 KiB aligned first segment with the signature in it;
 * NULL for anything else (a destroyed heap, an invented value: read without a fault) */
static TT_AI xheap *xheap_lookup(HANDLE hh)
{
    if (!hh || ((uintptr_t)hh & 0xFFFF)) return NULL;
    xheap *h = (xheap *)hh;
    size_t w;
    return peek_inline(&h->sig, &w) && w == xheap_sig(h) ? h : NULL;
}
static inline bool is_process_heap_handle(HANDLE h)
{
    xheap *ph = __atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE);
    return ph != NULL && h == (HANDLE)ph;
}
/* This thread's call carries HEAP_NO_SERIALIZE: Windows takes no lock for it, so it does not wait for another
 * thread's HeapLock either (bug: it did; a program that then destroyed the heap freed it under the waiter). Only that
 * wait is skipped: the call and the HeapLock holder's own calls still exclude each other (h->inner), so the heap stays
 * whole, and without a HeapLock holder it serialises like any other.
 * The frame of that call (heap_noser_call), 0: none; a jump out of it ends it (tt_seh_frames_left, seh.cpp). */
__thread uintptr_t tt_heap_noser;
static __thread pthread_t tl_heap_self;
static uint32_t g_heap_noser_active;
static uint32_t g_heap_noser_mb_reg;
enum xh_held { XH_NONE = 0, XH_LOCK = 1, XH_INNER = 2, XH_OWNED = 3 };
static __attribute__((noinline, cold)) void xh_offlock_wake(xheap *h)
{
    syscall(SYS_futex, &h->offlock, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
static inline bool xh_offlock_try_enter(xheap *h)
{
    uint32_t cur = __atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE);
    for (;;) {
        if (cur & XH_DYING) return false;
        if (__atomic_compare_exchange_n(&h->offlock, &cur, cur + 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
}
static inline void xh_offlock_leave(xheap *h)
{
    uint32_t prev = __atomic_fetch_sub(&h->offlock, 1u, __ATOMIC_ACQ_REL);
    if (__builtin_expect(prev & XH_DYING, 0)) xh_offlock_wake(h);
}
static __attribute__((noinline, cold)) void xh_commit_undo(void *p)
{
    auto *pin = (xh_commit_pin *)p;
    if (!pin) return;
    xheap *h = NULL;
    bool destroyed = false;
    {
        tt::PlainLock plk(xh_pin_lock);
        tt_pin_drop(pin);
        for (xh_commit_pin **pp = &xh_pins_head; *pp; pp = &(*pp)->next) {
            if (*pp == pin) { *pp = pin->next; break; }
        }
        h = pin->h;
        destroyed = pin->destroyed;
        pin->next = xh_pins_retired;
        __atomic_store_n(&xh_pins_retired, pin, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_xh_pins_drain_hook);
    }
    if (!destroyed && h) xh_offlock_leave(h);
}
static const unsigned XTB_WAITS = 64;
static __attribute__((noinline, cold)) void xh_wait(xheap *h)
{
    if (__atomic_load_n(&h->waits, __ATOMIC_RELAXED) < XTB_WAITS) __atomic_fetch_add(&h->waits, 1, __ATOMIC_RELAXED);
    pthread_mutex_lock(&h->lock);
}
static __attribute__((noinline, cold)) void heap_noser_mb_init(void)
{
    if (__builtin_expect(__atomic_load_n(&g_heap_noser_mb_reg, __ATOMIC_ACQUIRE) != 0, 1)) return;
    uint32_t mode = 3u;
    if (syscall(SYS_membarrier, 16 /* MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED */, 0, 0) == 0) {
        mode = 1u;
    } else {
        long q = syscall(SYS_membarrier, 0 /* MEMBARRIER_CMD_QUERY */, 0, 0);
        if (q >= 0 && (q & 1 /* MEMBARRIER_CMD_GLOBAL */)) mode = 2u;
    }
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(&g_heap_noser_mb_reg, &expected, mode, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (mode == 3u) __atomic_fetch_add(&g_heap_noser_active, 1u, __ATOMIC_SEQ_CST);
    }
}
static __attribute__((noinline, cold)) void heap_noser_membarrier(void)
{
    uint32_t mode = __atomic_load_n(&g_heap_noser_mb_reg, __ATOMIC_ACQUIRE);
    if (__builtin_expect(mode == 0, 0)) {
        heap_noser_mb_init();
        mode = __atomic_load_n(&g_heap_noser_mb_reg, __ATOMIC_ACQUIRE);
    }
    if (mode == 1u && syscall(SYS_membarrier, 8 /* MEMBARRIER_CMD_PRIVATE_EXPEDITED */, 0, 0) == 0) return;
    if (mode <= 2u) (void)syscall(SYS_membarrier, 1 /* MEMBARRIER_CMD_GLOBAL */, 0, 0);
}
static void heap_noser_active_undo(void *p)
{
    if (p) __atomic_fetch_sub(&g_heap_noser_active, 1u, __ATOMIC_ACQ_REL);
}
static __attribute__((noinline, cold)) xh_held xh_enter_held(xheap *h, pthread_t o)
{
    if (o == pthread_self()) { pthread_mutex_lock(&h->inner); return XH_INNER; }
    while (tt_heap_noser && __atomic_load_n(&h->owner, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&h->inner);
        if (__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE)) {
            while (__atomic_load_n(&h->owner_in, __ATOMIC_ACQUIRE) != 0) sched_yield();
            return XH_INNER;   /* HeapUnlock now waits for this call */
        }
        pthread_mutex_unlock(&h->inner);
    }
    xh_wait(h);
    return XH_LOCK;
}
/* the heap's lock (under HeapLock by this thread: XH_OWNED lockless fast path when no HEAP_NO_SERIALIZE
 * detour is active, else h->inner); xh_leave releases what was taken */
static inline xh_held xh_enter(xheap *h)
{
    if (pthread_t o = __atomic_load_n(&h->owner, __ATOMIC_RELAXED)) {
        if (__builtin_expect(o == tl_heap_self, 1)) {
            tt_nosuspend_enter();
            uint8_t d = (uint8_t)(h->owner_in + 1u);
            __atomic_store_n(&h->owner_in, d, __ATOMIC_RELAXED);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(__atomic_load_n(&g_heap_noser_active, __ATOMIC_RELAXED) == 0, 1))
                return XH_OWNED;
            __atomic_store_n(&h->owner_in, (uint8_t)(d - 1u), __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (__builtin_expect(pthread_mutex_trylock(&h->inner), 0)) pthread_mutex_lock(&h->inner);
            return XH_INNER;
        }
        return xh_enter_held(h, o);
    }
    if (__builtin_expect(pthread_mutex_trylock(&h->lock), 0)) xh_wait(h);
    return XH_LOCK;
}
static __attribute__((noinline, cold)) void lfh_free_slabs(lfh_slab *dead);
static unsigned xh_map_pause;   /* ms, TitaniaHeapTest: a mapping, and giving back the end of a big block, takes that long */
static void *xh_map(size_t size, DWORD type, DWORD prot, bool slab = false);
static __attribute__((noinline, cold)) void xh_keep(xseg *dead);
static xseg *xh_kept_take(const xheap *h, size_t size);
static __attribute__((noinline, cold)) void xh_free_dead(xseg *s)
{
    while (s) {
        xseg *next = s->next;
        tt_virtual_free(s->base, 0, MEM_RELEASE);
        free(s);
        s = next;
    }
}
static __attribute__((noinline, cold)) void xh_leave_dead(xheap *h)
{
    xseg *dead = h->dead_segs;
    lfh_slab *dead_lfh = h->dead_lfh_slabs;
    h->dead_segs = NULL;
    h->dead_lfh_slabs = NULL;
    pthread_mutex_unlock(&h->lock);   /* (nothing of the heap is touched after it: tt_HeapUnlock) */
    xh_keep(dead);
    lfh_free_slabs(dead_lfh);
}
static inline void xh_leave(xheap *h, xh_held taken)
{
    if (taken == XH_OWNED) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        __atomic_store_n(&h->owner_in, (uint8_t)(h->owner_in - 1u), __ATOMIC_RELEASE);
        tt_nosuspend_leave();
        return;
    }
    if (taken == XH_INNER) { pthread_mutex_unlock(&h->inner); return; }   /* dead segments/slabs stay queued until tt_HeapUnlock */
    if (__builtin_expect(!h->dead_segs && !h->dead_lfh_slabs, 1)) { pthread_mutex_unlock(&h->lock); return; }
    xh_leave_dead(h);
}
static inline unsigned xh_bin(size_t sz)
{
    if (sz < XFAST_MAX) return (unsigned)(sz >> XSHIFT);
    unsigned lg = 63 - (unsigned)__builtin_clzll((unsigned long long)sz);
    unsigned b = 64 + (lg - (XSHIFT + 6u)) * 16 + (unsigned)((sz >> (lg - 4)) & 15);
    return b < XNBINS ? b : (unsigned)(XNBINS - 1);
}
/* the first non-empty bin from b on, or -1 */
static inline int xh_next_bin(const xheap *h, unsigned b)
{
    if (b >= XNBINS) return -1;
    const xh_bins *lb = h->lbin;
    unsigned w = b / 64;
    uint64_t m = lb->map[w] & (~0ull << (b % 64));
    while (!m) { if (++w >= XMAPW) return -1; m = lb->map[w]; }
    return (int)(w * 64 + (unsigned)__builtin_ctzll(m));
}
static inline bool xh_span_writable(void *p, size_t n);
static inline xseg *xh_find_seg(xheap *h, const void *p, xseg *last = NULL);
/* a free chunk into its bin: its links and its size at its end (fault-safe under h->lock) */
static bool xh_link(xheap *h, xchunk *c)
{
    size_t m = 0, sz = 0;
    if (!xh_peek_csize(c, &m, &sz) || sz < XMIN) return false;
    unsigned b = xh_bin(sz);
    xh_bins *lb = h->lbin;
    if (!tt_poke((size_t *)((uint8_t *)c + sz) - 1, sz) || !tt_poke(&xh_prevf(c), (xchunk *)NULL)) {
        (void)tt_poke(&xh_nextf(c), (xchunk *)NULL);
        (void)tt_poke(&xh_prevf(c), (xchunk *)NULL);
        return false;
    }
    xchunk *head = lb->bins[b];
    /* Keep the largest chunk at head for multi-size bins so xh_fit hits in O(1) whenever any chunk fits. */
    if (b >= 64 && head) {
        size_t hm = 0, hsz = 0;
        xchunk *hn = NULL;
        if (xh_peek_csize(head, &hm, &hsz) && !(hm & XH_INUSE) && sz < hsz && xh_peek_ptr(&xh_nextf(head), &hn)) {
            if (tt_poke(&xh_prevf(c), head) && tt_poke(&xh_nextf(c), hn) &&
                (!hn || tt_poke(&xh_prevf(hn), c)) && tt_poke(&xh_nextf(head), c)) {
                if (sz > lb->bin_max[b]) lb->bin_max[b] = sz;
                return true;
            }
            if (hn) (void)tt_poke(&xh_prevf(hn), head);
            (void)tt_poke(&xh_prevf(c), (xchunk *)NULL);
        }
    }
    for (int limit = 64; head; limit--) {
        if (tt_poke(&xh_prevf(head), c)) break;
        /* Bin head page was write-protected by guest: detach it so linking c never faults under h->lock. */
        xchunk *next = NULL;
        if (!limit || !xh_peek_ptr(&xh_nextf(head), &next) || next == head || !xh_find_seg(h, next)) { head = NULL; break; }
        head = next;
    }
    if (!tt_poke(&xh_nextf(c), head)) {
        if (head) (void)tt_poke(&xh_prevf(head), (xchunk *)NULL);
        lb->bins[b] = head;
        if (!head) { lb->map[b / 64] &= ~(1ull << (b % 64)); lb->bin_max[b] = 0; }
        return false;
    }
    lb->bins[b] = c;
    lb->map[b / 64] |= 1ull << (b % 64);
    if (sz > lb->bin_max[b]) lb->bin_max[b] = sz;
    return true;
}
/* how many extra segments start at or below a: the last of them is the only one that can contain it (lock held) */
static inline unsigned xh_segs_upto(const xheap *h, uintptr_t a)
{
    unsigned lo = 0, hi = h->nsegs;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        if (h->segs[mid].base <= a) lo = mid + 1; else hi = mid;
    }
    return lo;
}
/* Locate the segment of `h` containing chunk `c` with at least XMIN bytes before the fence (lock held). (Bug: it walked the list
 * of all segments, for each free chunk xh_take looked at: with a large heap one allocation took milliseconds.) last: a segment of
 * `h` that is looked at first, for a walk: chunks freed one after another mostly lie in the same one */
static inline xseg *xh_find_seg(xheap *h, const void *p, xseg *last)
{
    uintptr_t a = (uintptr_t)p;
    if (!a || (a & (XALIGN - 1)) != (XHDR & (XALIGN - 1))) return NULL;
    xseg *s = last && a - (uintptr_t)xh_seg_base(last, h) < last->size ? last : &h->seg0;
    size_t at = a - (uintptr_t)xh_seg_base(s, h), hdr = xh_seg_hdr(s, h);
    if (at >= s->size) {
        unsigned i = xh_segs_upto(h, a);
        if (!i) return NULL;
        s = h->segs[i - 1].s; at = a - h->segs[i - 1].base; hdr = xh_seg_hdr(s, h);
    }
    return at >= hdr && at + XMIN + XFENCE <= s->size ? s : NULL;
}
static __attribute__((noinline, cold)) void xh_corrupt_log(const char *where, const xheap *h, const void *c)
{
    static uint32_t logged;
    if (tt_debug && __atomic_load_n(&logged, __ATOMIC_RELAXED) < 8 && __atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) < 8)
        TT_TRACE("xheap %p: corrupt free chunk %p in %s — skipping unlink\n", (const void *)h, c, where);
}
static bool xh_unlink(xheap *h, xchunk *c)   /* (c's size as it was linked; validates links and writability before mutating) */
{
    xseg *sc = xh_find_seg(h, c);
    if (!sc) { xh_corrupt_log("xh_unlink(seg)", h, c); return false; }
    size_t cm = 0, sz = 0;
    xchunk *n = NULL, *p = NULL;
    if (!xh_peek_csize(c, &cm, &sz) || !xh_peek_ptr(&xh_nextf(c), &n) || !xh_peek_ptr(&xh_prevf(c), &p))
        return false;
    uintptr_t hi = (uintptr_t)xh_fence(sc, h);
    if ((cm & XH_INUSE) || sz < XMIN || (sz & (XALIGN - 1)) || sz > hi - (uintptr_t)c
        || (n && ((uintptr_t)n & (XALIGN - 1)) != (XHDR & (XALIGN - 1)))) {
        xh_corrupt_log("xh_unlink(hdr)", h, c);
        return false;
    }
    unsigned b = xh_bin(sz);
    if (b >= XNBINS) { xh_corrupt_log("xh_unlink(bin)", h, c); return false; }
    xh_bins *lb = h->lbin;
    if (p) {
        xchunk *pn = NULL;
        if (!xh_find_seg(h, p) || !xh_peek_ptr(&xh_nextf(p), &pn) || pn != c) { xh_corrupt_log("xh_unlink(prev)", h, c); return false; }
    } else if (lb->bins[b] != c) {
        xh_corrupt_log("xh_unlink(head)", h, c);
        return false;
    }
    if (n) {
        xchunk *np = NULL;
        if (!xh_find_seg(h, n) || !xh_peek_ptr(&xh_prevf(n), &np) || np != c) {
            xh_corrupt_log("xh_unlink(next)", h, c);
            return false;
        }
        if (!tt_poke(&xh_prevf(n), p)) return false;
    }
    if (p) {
        if (!tt_poke(&xh_nextf(p), n)) {
            if (n) (void)tt_poke(&xh_prevf(n), c);
            return false;
        }
    } else if (!(lb->bins[b] = n)) {
        lb->map[b / 64] &= ~(1ull << (b % 64));
        lb->bin_max[b] = 0;
    }
    return true;
}
/* a segment's one free chunk of `area` bytes and its fence (hdr: where the first chunk starts; the word
 * before it says how far that is, for the free of a first chunk) */
static xchunk *xh_format(xheap *h, xseg *s, size_t hdr, size_t area)
{
    xchunk *c = (xchunk *)(xh_seg_base(s, h) + hdr);
    ((size_t *)c)[-1] = hdr;
    xh_set_size(c, area | XH_PINUSE | XH_FIRST);   /* nothing before it to merge with */
    xchunk *fence = xh_next(c);
    xh_set_fence(fence, 0);   /* size 0, in use: nothing after it to merge with */
    xh_link(h, c);
    return c;
}
static inline DWORD xh_prot(DWORD flags) { return flags & HEAP_CREATE_ENABLE_EXECUTE_ ? 0x40 /* PAGE_EXECUTE_READWRITE */ : 0x04 /* PAGE_READWRITE */; }
static void xh_not_roomy(xheap *h, xseg *s)
{
    for (xseg **at = &h->roomy; *at; at = &(*at)->next_roomy)
        if (*at == s) { *at = s->next_roomy; s->next_roomy = NULL; return; }
}
static xchunk *xh_fit(xheap *h, unsigned b, size_t need, size_t looks);
static uint32_t xh_commit_gen, xh_commit_waiters;   /* off-lock xh_grow_commit completion counter + waiter count */
/* Re-derive the tail chunk immediately preceding s's fence under h->lock. */
static bool xh_peek_seg_tail(xheap *h, xseg *s, xchunk **old_fence_out, xchunk **tail_out, size_t *tail_sz_out)
{
    xchunk *old_fence = xh_fence(s, h);
    xchunk *tail = NULL;
    size_t tail_sz = 0, fm = 0, fsz = 0;
    if (!xh_peek_csize(old_fence, &fm, &fsz)) return false;
    if (!(fm & XH_PINUSE)) {
        size_t psz = 0;
        uintptr_t lo = (uintptr_t)xh_first(s, h);
        if (peek_inline((const size_t *)old_fence - 1, &psz) && psz >= XMIN && (psz & (XALIGN - 1)) == 0 && psz <= (uintptr_t)old_fence - lo) {
            xchunk *pv = (xchunk *)((uint8_t *)old_fence - psz);
            size_t pm = 0, pvsz = 0;
            if (xh_peek_csize(pv, &pm, &pvsz) && pvsz == psz && !(pm & XH_INUSE) && tt_poke(&pv->size, pm)) { tail = pv; tail_sz = psz; }
        }
    }
    if (!tail && !tt_poke(&old_fence->size, fm)) return false;
    *old_fence_out = old_fence;
    *tail_out = tail;
    *tail_sz_out = tail_sz;
    return true;
}
/* Extend committed pages of an existing lazily-committed private segment (lock held via *held). */
static xchunk *xh_grow_commit(xheap *h, size_t need, xh_held &held, tt::UnwindUndo *commit_undo = nullptr)
{
    if (h->fixed || h->is_process || need > (size_t)-1 / 2) return NULL;
retry:
    bool saw_committing = false;
    /* (no big block's segment: blocks came to lie behind one, and lost their memory when that was made smaller. Bug: it walked the
     * list of all segments, big ones too) */
    for (xseg *s = h->roomy; s; s = s->next_roomy) {
        if (s->committing) { saw_committing = true; continue; }
        xchunk *old_fence = NULL, *tail = NULL;
        size_t tail_sz = 0;
        if (!xh_peek_seg_tail(h, s, &old_fence, &tail, &tail_sz)) continue;
        size_t min_extra = tail_sz < need ? need - tail_sz : 0;
        size_t min_delta = (min_extra + 0xFFFu) & ~(size_t)0xFFFu;
        size_t avail = s->reserved - s->size;
        if (!min_delta || min_delta > avail) continue;
        size_t delta = (need + 0xFFFu) & ~(size_t)0xFFFu;
        if (delta > avail) {
            if (s != &h->seg0 && !h->commit_routine) continue;
            delta = min_delta;
        }
        if (s == &h->seg0 && h->commit_routine) {
            size_t old_size = s->size;
            void *addr = xh_seg_base(s, h) + old_size;
            SIZE_T csz = delta;
            xheap::commit_routine_t fn = h->commit_routine;
            xh_commit_pin *pin = (xh_commit_pin *)calloc(1, sizeof *pin);
            if (!pin) continue;
            if (!tt_pin_add(pin)) {
                free(pin);
                continue;
            }
            if (!xh_offlock_try_enter(h)) {
                tt_pin_drop(pin);
                free(pin);
                xh_leave(h, held);
                held = XH_NONE;
                return NULL;
            }
            tt_nosuspend_enter();
            xh_leave(h, held);
            NTSTATUS cst = (NTSTATUS)0xC0000005u; /* STATUS_ACCESS_VIOLATION */
            bool destroyed = false;
            {
                /* H82-DLK-02 #3: commit_undo was constructed in xh_take before h->lock / tt_nosuspend_enter(). */
                {
                    tt::SysvScopedLock plk(xh_pin_lock);
                    pin->h = h;
                    pin->next = xh_pins_head;
                    xh_pins_head = pin;
                    if (commit_undo) commit_undo->held(pin);
                }
                tt_nosuspend_leave();
                if (tt_code_callable((const void *)fn)) {
                    tt::AppCall app;
                    cst = fn((void *)h, &addr, &csz);
                }
                if (commit_undo) commit_undo->back();
                tt_nosuspend_enter();
                {
                    tt::SysvScopedLock plk(xh_pin_lock);
                    if (commit_undo) commit_undo->held(nullptr);
                    tt_pin_drop(pin);
                    for (xh_commit_pin **pp = &xh_pins_head; *pp; pp = &(*pp)->next) {
                        if (*pp == pin) { *pp = pin->next; break; }
                    }
                    destroyed = pin->destroyed;
                }
                if (destroyed) tt_nosuspend_leave();
            }
            free(pin);
            xh_drain_retired_pins();
            if (destroyed) {
                held = XH_NONE;
                return NULL;
            }
            if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
                xh_offlock_leave(h);
                tt_nosuspend_leave();
                held = XH_NONE;
                return NULL;
            }
            held = xh_enter(h);
            if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
                xh_leave(h, held);
                xh_offlock_leave(h);
                tt_nosuspend_leave();
                held = XH_NONE;
                return NULL;
            }
            xh_offlock_leave(h);
            tt_nosuspend_leave();
            if (cst < 0) continue;
            if (s->size != old_size) {
                /* Another thread committed while h->lock was dropped: re-check seg0 from scratch. */
                continue;
            }
            avail = s->reserved - s->size;
            size_t got = (csz > avail ? avail : (size_t)csz) & ~(size_t)0xFFFu;
            if (got < delta) continue;
            delta = got;
            if (!xh_peek_seg_tail(h, s, &old_fence, &tail, &tail_sz)) continue;
        } else {
            /* a sixteenth of the segment at once, 1 MB at most (bug: nearly every larger block of a growing heap came here);
             * drop h->lock during MEM_COMMIT when not under explicit HeapLock so other threads do not stall on mem_lock/mprotect. */
            DWORD err = 0;
            uint8_t *end = xh_seg_base(s, h) + s->size;
            const size_t more = std::min(avail, std::max(delta, std::min(s->reserved / 16, (size_t)1 << 20) & ~(size_t)0xFFF));
            if (held == XH_LOCK) {
                DWORD prot = xh_prot(h->flags);
                if (!xh_offlock_try_enter(h)) { xh_leave(h, held); held = XH_NONE; return NULL; }
                s->committing = 1;
                tt_nosuspend_enter();
                xh_leave(h, held);
                size_t got = 0;
                if (tt_virtual_alloc(end, more, MEM_COMMIT, prot, &err)) got = more;
                else if (more != delta && tt_virtual_alloc(end, delta, MEM_COMMIT, prot, &err)) got = delta;
                if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
                    __atomic_fetch_add(&xh_commit_gen, 1u, __ATOMIC_SEQ_CST);
                    if (__atomic_load_n(&xh_commit_waiters, __ATOMIC_SEQ_CST))
                        syscall(SYS_futex, &xh_commit_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
                    xh_offlock_leave(h);
                    tt_nosuspend_leave();
                    held = XH_NONE;
                    return NULL;
                }
                held = xh_enter(h);
                if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
                    s->committing = 0;
                    __atomic_fetch_add(&xh_commit_gen, 1u, __ATOMIC_SEQ_CST);
                    bool wake = __atomic_load_n(&xh_commit_waiters, __ATOMIC_SEQ_CST) != 0;
                    xh_leave(h, held);
                    if (wake) syscall(SYS_futex, &xh_commit_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
                    xh_offlock_leave(h);
                    tt_nosuspend_leave();
                    held = XH_NONE;
                    return NULL;
                }
                s->committing = 0;
                __atomic_fetch_add(&xh_commit_gen, 1u, __ATOMIC_SEQ_CST);
                if (__atomic_load_n(&xh_commit_waiters, __ATOMIC_SEQ_CST))
                    syscall(SYS_futex, &xh_commit_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
                xh_offlock_leave(h);
                tt_nosuspend_leave();
                if (!got) continue;
                delta = got;
                if (!xh_peek_seg_tail(h, s, &old_fence, &tail, &tail_sz)) continue;
            } else {
                if (tt_virtual_alloc(end, more, MEM_COMMIT, xh_prot(h->flags), &err)) delta = more;
                else if (more == delta || !tt_virtual_alloc(end, delta, MEM_COMMIT, xh_prot(h->flags), &err)) continue;
            }
        }
        bool merged = tail && xh_unlink(h, tail);
        xchunk *c;
        if (merged) {
            c = tail;
            size_t cm = 0;
            if (!peek_inline(&c->size, &cm) || !tt_poke(&c->size, (tail_sz + delta) | (cm & (XH_PINUSE | XH_FIRST)))) {
                (void)xh_link(h, tail);
                continue;
            }
        } else {
            c = old_fence;
            if (!tt_poke(&c->size, delta | XH_PINUSE)) continue;
        }
        s->size += delta;
        if (s->size >= s->reserved) xh_not_roomy(h, s);
        if (s == &h->seg0)
            h->hdr.NumberOfUnCommittedPages = (ULONG)((s->reserved > s->size ? s->reserved - s->size : 0) / 0x1000u);
        xh_set_fence(xh_fence(s, h), 0);
        if (xh_link(h, c) && xh_csize(c) >= need) return c;
    }
    if (saw_committing && held == XH_LOCK) {
        uint32_t cg = __atomic_load_n(&xh_commit_gen, __ATOMIC_ACQUIRE);
        if (!xh_offlock_try_enter(h)) { xh_leave(h, held); held = XH_NONE; return NULL; }
        __atomic_fetch_add(&xh_commit_waiters, 1u, __ATOMIC_SEQ_CST);
        tt_nosuspend_enter();
        xh_leave(h, held);
        if (!(__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING)) {
            tt_nosuspend_enter();
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_promote_nested_suspend();
            syscall(SYS_futex, &xh_commit_gen, FUTEX_WAIT_PRIVATE, cg, NULL, NULL, 0);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            tt_nosuspend_leave();
        }
        __atomic_fetch_sub(&xh_commit_waiters, 1u, __ATOMIC_ACQ_REL);
        if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
            xh_offlock_leave(h);
            tt_nosuspend_leave();
            held = XH_NONE;
            return NULL;
        }
        held = xh_enter(h);
        if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
            xh_leave(h, held);
            xh_offlock_leave(h);
            tt_nosuspend_leave();
            held = XH_NONE;
            return NULL;
        }
        xh_offlock_leave(h);
        tt_nosuspend_leave();
        const unsigned b = xh_bin(need);
        xchunk *c = need < XFAST_MAX ? h->lbin->bins[b] : xh_fit(h, b, need, (size_t)-1);
        if (int nb; !c && (nb = xh_next_bin(h, b + 1)) >= 0) c = h->lbin->bins[nb];
        if (c) return c;
        goto retry;
    }
    return NULL;
}
/* a new segment with room for a chunk of `need` bytes, not in the heap yet; NULL: none. Without the heap's lock (bug: every other
 * thread waited while the system mapped it). room: address space behind a big block that it can grow into (xh_commit_more), if there
 * is that much. fresh: its pages are zero */
static __attribute__((noinline)) xseg *xh_map_seg(xheap *h, size_t need, bool *fresh, size_t room = 0)
{
    if (need > (size_t)-1 / 2 || h->fixed || (h->external_base && !(h->flags & HEAP_GROWABLE_))) return NULL;
    static constexpr size_t XSEG_MAX_GROW = 0xFD0000;   /* Windows max subheap grow size */
    /* Allocations above the virtual-memory threshold get a dedicated segment aligned to 8*sizeof(void*)
     * (0x40 on x64, 0x20 on x86) with that bit set, matching Windows HEAP_VIRTUAL_ALLOC_ENTRY alignment. */
    bool vblk = need > XFIXED_MAX;
    size_t seg_hdr = vblk ? XVBLK_OFF : XSEG;
    size_t want = need + seg_hdr + XFENCE, min_sz = (want + 0xFFFF) & ~(size_t)0xFFFF;
    size_t g = __atomic_load_n(&h->next_grow, __ATOMIC_RELAXED);
    size_t sz = vblk ? min_sz + (room & ~(size_t)0xFFFF) : min_sz >= g ? min_sz : g;
    DWORD err = 0;
    const DWORD type = h->is_process && !(vblk && room) ? MEM_RESERVE | MEM_COMMIT : MEM_RESERVE;
    size_t commit_sz = 0x1000 + ((need + 0xFFFu) & ~(size_t)0xFFFu);
    if (commit_sz < ((want + 0xFFFu) & ~(size_t)0xFFFu)) commit_sz = (want + 0xFFFu) & ~(size_t)0xFFFu;
    xseg *s = vblk ? NULL : xh_kept_take(h, min_sz);
    if (s) {
        sz = s->reserved;
        commit_sz = h->is_process ? sz : std::min(sz, std::max(s->size, commit_sz));
        /* (all of it: the program may have changed the protection of pages of a block it freed) */
        if (!tt_virtual_alloc(s->base, commit_sz, MEM_COMMIT, xh_prot(h->flags), &err)) { xh_free_dead(s); return NULL; }
        *fresh = false;
    } else {
        if (!(s = (xseg *)malloc(sizeof *s))) return NULL;
        uint8_t *base = (uint8_t *)xh_map(sz, type, xh_prot(h->flags));
        if (!base && sz > min_sz) base = (uint8_t *)xh_map(sz = min_sz, type, xh_prot(h->flags));
        if (type & MEM_COMMIT || commit_sz > sz) commit_sz = sz;
        if (base && type == MEM_RESERVE && !tt_virtual_alloc(base, commit_sz, MEM_COMMIT, xh_prot(h->flags), &err)) {
            tt_virtual_free(base, 0, MEM_RELEASE);
            base = NULL;
        }
        if (!base) { free(s); return NULL; }
        s->base = base; s->gen = h->gen;
        *fresh = true;
    }
    if (*fresh && !h->is_process && !vblk && sz >= g) __atomic_store_n(&h->next_grow, g < XSEG_MAX_GROW / 2 ? g * 2 : XSEG_MAX_GROW, __ATOMIC_RELAXED);
    s->size = commit_sz; s->reserved = sz; s->hdr_off = (uint16_t)seg_hdr; s->committing = 0;
    return s;
}
/* it becomes one of the heap's: its one free chunk (lock held) */
static xchunk *xh_link_seg(xheap *h, xseg *s)
{
    if (h->nsegs == h->segs_cap) {
        unsigned cap = 16;
        if (h->segs_cap) {
            if (h->segs_cap > UINT_MAX / 2u) { s->next = h->dead_segs; h->dead_segs = s; return NULL; }
            cap = h->segs_cap * 2u;
        }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof *h->segs, &bytes)) { s->next = h->dead_segs; h->dead_segs = s; return NULL; }
        xseg_at *at = (xseg_at *)realloc(h->segs, bytes);
        if (!at) { s->next = h->dead_segs; h->dead_segs = s; return NULL; }
        h->segs = at; h->segs_cap = cap;
    }
    /* append at tail so HeapWalk preserves creation order */
    xseg *tail = h->seg0.prev ? h->seg0.prev : &h->seg0;
    s->prev = tail; s->next = NULL;
    tail->next = s;
    h->seg0.prev = s;
    unsigned at = xh_segs_upto(h, (uintptr_t)xh_seg_base(s, h));
    memmove(h->segs + at + 1, h->segs + at, (h->nsegs++ - at) * sizeof *h->segs);
    h->segs[at] = { (uintptr_t)xh_seg_base(s, h), s };
    h->walk_seg = NULL;
    if (s->size < s->reserved && !xh_seg_is_vblk(s, h)) { xseg **at = &h->roomy; while (*at) at = &(*at)->next_roomy; *at = s; s->next_roomy = NULL; }
    return xh_format(h, s, s->hdr_off, s->size - s->hdr_off - XFENCE);
}
static xchunk *xh_fit(xheap *h, unsigned b, size_t need, size_t looks);
/* the heap grows for a chunk of `need` bytes; its lock is let go meanwhile */
static xchunk *xh_grow(xheap *h, size_t need, bool *fresh, xh_held &held, tt::UnwindUndo *commit_undo = nullptr)
{
    const unsigned had = h->nsegs;
    const uint32_t had_commit = __atomic_load_n(&xh_commit_gen, __ATOMIC_RELAXED);
    if (!xh_offlock_try_enter(h)) { xh_leave(h, held); held = XH_NONE; return NULL; }
    tt_nosuspend_enter();
    xh_leave(h, held);
    xseg *s = xh_map_seg(h, need, fresh);
    if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
        xh_offlock_leave(h);
        tt_nosuspend_leave();
        if (s) xh_free_dead(s);
        held = XH_NONE;
        return NULL;
    }
    held = xh_enter(h);
    if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
        xh_leave(h, held);
        xh_offlock_leave(h);
        tt_nosuspend_leave();
        if (s) xh_free_dead(s);
        held = XH_NONE;
        return NULL;
    }
    xh_offlock_leave(h);
    tt_nosuspend_leave();
    if (h->nsegs != had || __atomic_load_n(&xh_commit_gen, __ATOMIC_RELAXED) != had_commit) {   /* another thread was quicker: is there room now? (bug: 32 threads had a segment of up to 16 MB each) */
        const unsigned b = xh_bin(need);
        xchunk *c = need < XFAST_MAX ? h->lbin->bins[b] : xh_fit(h, b, need, (size_t)-1);
        if (int nb; !c && (nb = xh_next_bin(h, b + 1)) >= 0) c = h->lbin->bins[nb];
        if (!c) c = xh_grow_commit(h, need, held, commit_undo);
        if (held == XH_NONE) { if (s) xh_free_dead(s); return NULL; }
        if (c) {
            if (s) { s->next = h->dead_segs; h->dead_segs = s; }
            *fresh = false;
            return c;
        }
    }
    return s ? xh_link_seg(h, s) : NULL;
}
/* split a free or unsplit chunk `c` of total size `csz` into `need` + free remainder (if >= XMIN); returns final size of `c` */
static size_t xh_split_raw(xheap *h, xchunk *c, size_t csz, size_t need)
{
    if (csz < need || csz - need < XMIN) return csz;
    xchunk *nx = (xchunk *)((uint8_t *)c + csz), *r = (xchunk *)((uint8_t *)c + need);
    size_t rsz = csz - need;
    if (!xh_span_writable(r, XMIN)) return csz;
    xseg *seg = xh_find_seg(h, c);
    uintptr_t hi = seg ? (uintptr_t)xh_fence(seg, h) : 0;
    size_t nxm = 0, nxsz = 0;
    bool merged_nx = false;
    if (seg && (uintptr_t)nx < hi && xh_peek_csize(nx, &nxm, &nxsz) && !(nxm & XH_INUSE)
        && nxsz >= XMIN && (nxsz & (XALIGN - 1)) == 0 && nxsz <= hi - (uintptr_t)nx
        && tt_poke(&nx->size, nxm) && tt_poke((size_t *)((uint8_t *)nx + nxsz) - 1, nxsz)) {
        if (xh_unlink(h, nx)) { rsz += nxsz; merged_nx = true; }
    }
    if (!merged_nx && !tt_touch_write_byte((uint8_t *)r + rsz - sizeof(size_t)))
        return csz;
    if (!tt_poke(&r->size, rsz | XH_PINUSE)) {
        if (merged_nx) (void)xh_link(h, nx);
        return csz;
    }
    xchunk *after = (xchunk *)((uint8_t *)r + rsz);
    size_t am = 0, asz = 0;
    bool after_inuse = xh_peek_csize(after, &am, &asz) && (am & XH_INUSE);
    if (after_inuse) (void)xh_try_and_size(after, ~XH_PINUSE);
    if (!xh_link(h, r)) {
        if (after_inuse) (void)xh_try_or_size(after, XH_PINUSE);
        if (merged_nx) {
            (void)tt_poke(&nx->size, nxsz | XH_PINUSE);
            (void)xh_link(h, nx);
        }
        return csz;
    }
    return need;
}
static inline size_t xh_need(size_t n) { size_t need = (n + XHDR + XALIGN - 1) & ~(XALIGN - 1); return need < XMIN ? XMIN : need; }

/* the thread caches: small chunks this thread freed, for the one heap it used last (gen tells a heap made
 * at the same address later from it). Taken and given without the lock; given back to the heap (its given
 * chain, xtc_flush) when the thread moves on to another heap for good, and when it ends. */
#define XTC_CLASSES 128   /* chunks below 2 KiB */
/* and the last few larger ones, from 16 KiB on, of any heap that can grow, oldest first (bug: threads that use blocks above what
 * slabs have met at the heap's lock with each call). Only once calls had to wait for that lock some times: a chunk kept is one that
 * its neighbours cannot merge with, and blocks of a program with one thread grow in place more often without it */
static const size_t XTB_MIN = 0x4000, XTB_BYTES = (size_t)1 << 20;
static const unsigned XTB_N = 4;
static const unsigned XTB_THREADS = TT_64 ? 64 : 16;   /* that many threads at most, each until it ends: idle ones keep it all */
struct xtb_chunk { xchunk *c; xheap *h; size_t sz; unsigned gen; };
struct xh_tcache { xheap *h; unsigned gen, misses, total; uint32_t seq; xchunk *bin[XTC_CLASSES]; uint8_t n[XTC_CLASSES]; unsigned nbig; size_t big_bytes; xtb_chunk big[XTB_N]; bool keeps; uint64_t serial; };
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
static void xh_consolidate(xheap *h);
static void xh_give(xheap *h, xchunk *head, xchunk *tail)
{
    xchunk *old = __atomic_load_n(&h->given, __ATOMIC_RELAXED);
    do {
        if (!tt_poke(&xh_fast_next(tail), old)) return;
    } while (!__atomic_compare_exchange_n(&h->given, &old, head, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static xtb_chunk xtb_remove(xh_tcache *t, unsigned i)
{
    xtb_chunk b = t->big[i];
    tt_nosuspend_enter();   /* (tt_heap_thread_gone reads the list of a thread that was ended anywhere) */
    memmove(&t->big[i], &t->big[i + 1], (--t->nbig - i) * sizeof b);
    t->big_bytes -= b.sz;
    tt_nosuspend_leave();
    return b;
}
static pthread_mutex_t xtb_lock = PTHREAD_MUTEX_INITIALIZER;
static xh_tcache *xtb_keepers[XTB_THREADS];
static unsigned xtb_nkeepers;
static __attribute__((noinline, cold)) bool xtb_join(xh_tcache *t)
{
    if (__atomic_load_n(&xtb_nkeepers, __ATOMIC_RELAXED) == XTB_THREADS) return false;
    pthread_mutex_lock(&xtb_lock);
    if (xtb_nkeepers < XTB_THREADS) {
        t->serial = tt_issuer();
        t->keeps = true;
        xtb_keepers[xtb_nkeepers] = t;
        __atomic_store_n(&xtb_nkeepers, xtb_nkeepers + 1, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&xtb_lock);
    return t->keeps;
}
/* the entry of a cache, or of the thread with this serial; NULL: it has none */
static xh_tcache *xtb_leave(const xh_tcache *t, uint64_t serial)
{
    xh_tcache *found = NULL;
    pthread_mutex_lock(&xtb_lock);
    for (unsigned i = 0; i < xtb_nkeepers && !found; i++)
        if (t ? xtb_keepers[i] == t : xtb_keepers[i]->serial == serial) {
            found = xtb_keepers[i];
            xtb_keepers[i] = xtb_keepers[xtb_nkeepers - 1];
            __atomic_store_n(&xtb_nkeepers, xtb_nkeepers - 1, __ATOMIC_RELAXED);
        }
    pthread_mutex_unlock(&xtb_lock);
    return found;
}
/* one of the larger chunks back to its heap, if that is still there */
static void xtb_give(const xtb_chunk &b)
{
    pthread_mutex_lock(&heaps_lock);
    if (xheap *h = xheap_lookup((HANDLE)b.h); h && h->gen == b.gen) xh_give(h, b.c, b.c);
    pthread_mutex_unlock(&heaps_lock);
}
/* TerminateThread ended the thread: it does not run any more, or it is the caller */
void tt_heap_thread_gone(uint64_t serial)
{
    if (xh_tcache *t = serial ? xtb_leave(NULL, serial) : NULL) while (t->nbig) xtb_give(xtb_remove(t, 0));
}
static void xtc_empty(xh_tcache *t, xheap *h)   /* (h: it is there; fault-safe under heaps_lock / h->lock) */
{
    xchunk *head = NULL, *tail = NULL;
    for (int i = 0; h && i < XTC_CLASSES; i++) {
        for (xchunk *c = t->bin[i], *next = NULL; c; c = next) {
            if (!xh_peek_ptr(&xh_fast_next(c), &next)) break;
            if (!tt_poke(&xh_fast_next(c), (xchunk *)NULL)) continue;
            if (tail) {
                if (!tt_poke(&xh_fast_next(tail), c)) { head = tail = c; continue; }
            } else {
                head = c;
            }
            tail = c;
        }
    }
    if (head) xh_give(h, head, tail);
    memset(t->bin, 0, sizeof t->bin); memset(t->n, 0, sizeof t->n);
    t->total = 0;
    t->seq++;
}
static void xtc_flush(xh_tcache *t)
{
    if (!t->total) return;
    pthread_mutex_lock(&heaps_lock);
    xheap *h = xheap_lookup((HANDLE)t->h);
    xtc_empty(t, h && h->gen == t->gen ? h : NULL);
    pthread_mutex_unlock(&heaps_lock);
}
static void xtc_thread_end(void *v) { xh_tcache *t = (xh_tcache *)v; xtc_flush(t); if (t->keeps) xtb_leave(t, 0); while (t->nbig) xtb_give(xtb_remove(t, 0)); xtc_p = NULL; free(t); }
static void xtc_key_init(void) { pthread_key_create(&xtc_key, xtc_thread_end); }
static xh_tcache *xtc_make(void)
{
    xh_tcache *t = (xh_tcache *)calloc(1, sizeof *t);
    if (!t) return NULL;
    pthread_once(&xtc_once, xtc_key_init);
    pthread_setspecific(xtc_key, t);
    return xtc_p = t;
}
/* make h this thread's cached heap: at once when the cache is empty, else after 64 frees in a row went
 * elsewhere (a thread that alternates between two heaps keeps its cache); NULL: not now */
__attribute__((noinline)) static xh_tcache *xtc_switch(xheap *h)
{
    xh_tcache *t = xtc_p;
    if (!t && !(t = xtc_make())) return NULL;
    if (t->total && t->h == h && t->gen != h->gen) xtc_flush(t);   /* (a heap gone, another at its address) */
    if (t->total && ++t->misses < 64) return NULL;
    if (!__atomic_load_n(&h->fast_max, __ATOMIC_RELAXED)) return NULL;   /* (xh_fast_full) */
    xtc_flush(t);
    t->h = h; t->gen = h->gen; t->misses = 0; t->seq++;
    return t;
}
static inline xh_tcache *xtc_for(xheap *h) { xh_tcache *t = xtc_p; return t && t->h == h && t->gen == h->gen ? t : NULL; }

/* The fast lists hold XFAST_BYTES, then freed chunks are merged at once, and with each a few of the lists, so that no call has much
 * to do (bug: 250 MB of freed small blocks stayed committed until an allocation found nothing). Merging and splitting the chunks of
 * a program that frees and allocates them every frame costs up to twice as much, so once as much was allocated again as the lists held
 * they are used again, for twice as much each time, up to XFAST_BYTES_MAX. The cache of a thread that comes here goes, too: 300 chunks
 * in it, freed in any order, keep all segments of the heap (lock held) */
static const size_t XFAST_BYTES = (size_t)4 << 20, XFAST_BYTES_MAX = (size_t)(TT_64 ? 1024 : 256) << 20;   /* (a 32-bit program needs the address space elsewhere) */
static void xh_take_given(xheap *h);
static __attribute__((noinline, cold)) void xh_fast_full(xheap *h, size_t sz)
{
    h->fast_room += sz;   /* (this chunk does not go there) */
    if (h->fast_max) { h->fast_room -= h->fast_max; __atomic_store_n(&h->fast_max, 0, __ATOMIC_RELAXED); h->fast_again = 0; }
    if (xh_tcache *t = xtc_for(h)) { t->h = NULL; xtc_empty(t, h); xh_take_given(h); }
    for (unsigned i = 0, left = 8; i < 64 && left && h->fast_room; ) {
        xchunk *c = h->fast[i];
        if (!c) { i++; continue; }
        size_t cm = 0, csz = 0;
        xchunk *fn = NULL;
        if (!xh_find_seg(h, c) || !xh_peek_csize(c, &cm, &csz) || !(cm & XH_INUSE) || !xh_peek_ptr(&xh_fast_next(c), &fn)) {
            h->fast[i] = NULL;
            i++;
            continue;
        }
        h->fast[i] = fn; h->fast_room += csz; left--;
        if (xh_clear_inuse_for_release(c)) xh_release(h, c);
    }
}
static __attribute__((noinline, cold)) void xh_fast_again(xheap *h, size_t need)
{
    if ((h->fast_again += need) < h->fast_limit) return;
    h->fast_limit = std::min(h->fast_limit * 2, XFAST_BYTES_MAX);
    __atomic_store_n(&h->fast_max, h->fast_limit, __ATOMIC_RELAXED);
    h->fast_room += h->fast_max;
}
/* a chunk nobody uses any more: into the fast lists or, merged, into the bins (lock held) */
static TT_AI void xh_unused(xheap *h, xchunk *c, size_t sz)
{
    if (sz < XFAST_MAX && !(h->flags & 1)) {
        if (__builtin_expect((h->fast_room -= sz) >= 0, 1)) {
            if (tt_poke(&xh_fast_next(c), h->fast[sz >> XSHIFT])) { h->fast[sz >> XSHIFT] = c; return; }
            h->fast_room += sz;
            return;
        }
        xh_fast_full(h, sz);
    }
    if (xh_clear_inuse_for_release(c)) xh_release(h, c);
}
/* the chunks thread caches gave back, into the fast lists (or the bins, from 1 KiB) (lock held) */
__attribute__((noinline)) static void xh_take_given(xheap *h)
{
    xchunk *c = __atomic_exchange_n(&h->given, (xchunk *)NULL, __ATOMIC_ACQUIRE);
    for (xchunk *n = NULL; c; c = n) {
        size_t cm = 0, sz = 0;
        if (!xh_find_seg(h, c) || !xh_peek_ptr(&xh_fast_next(c), &n) || !xh_peek_csize(c, &cm, &sz)) { xh_corrupt_log("xh_take_given", h, c); break; }
        xh_unused(h, c, sz);
    }
}
/* a larger chunk this thread freed, of just that size (only the header is touched); NULL: none */
static __attribute__((noinline)) xchunk *xtb_take(xheap *h, size_t need, size_t n)
{
    xh_tcache *t = xtc_p;
    if (!t || __atomic_load_n(&h->owner, __ATOMIC_RELAXED)) return NULL;
    for (unsigned i = t->nbig; i--; )
        if (t->big[i].h == h && t->big[i].gen == h->gen && t->big[i].sz >= need && t->big[i].sz - need < XMIN) {
            xchunk *c = xtb_remove(t, i).c;
            if (xh_revive_safe(c, n)) return c;
        }
    return NULL;
}
/* a larger chunk that is freed into this thread's cache; -1: not that one, else the error of the free */
static __attribute__((noinline)) int xtb_put(xheap *h, xchunk *c, size_t sz)
{
    size_t m = 0;
    if (sz > XFIXED_MAX || !peek_inline(&c->size, &m) || (m & XH_VBLK) || h->fixed
        || (h->flags & (HEAP_GROWABLE_ | 1)) != HEAP_GROWABLE_ || __atomic_load_n(&h->owner, __ATOMIC_ACQUIRE)) return -1;
    xh_tcache *t = xtc_p;
    if (!t && !(t = xtc_make())) return -1;
    if (!t->keeps && !xtb_join(t)) return -1;
    int cleared = xh_try_clear_live_safe(c);
    if (cleared < 0) return -1;   /* fall back to xh_free_locked for clean tt_raise_guest_fault + retry */
    if (!cleared) return ERROR_INVALID_PARAMETER;
    while (t->nbig == XTB_N || t->big_bytes + sz > XTB_BYTES) {
        xtb_chunk b = xtb_remove(t, 0);
        if (b.h != h || b.gen != h->gen) { xtb_give(b); continue; }
        xh_held taken = xh_enter(h);
        if (xh_clear_inuse_for_release(b.c)) xh_release(h, b.c);
        xh_leave(h, taken);
    }
    tt_nosuspend_enter();
    t->big[t->nbig++] = { c, h, sz, h->gen };
    t->big_bytes += sz;
    tt_nosuspend_leave();
    return 0;
}
/* the ones of h that this thread has, back into the bins (lock held): whether there were any */
static bool xtb_drain(xheap *h)
{
    xh_tcache *t = xtc_p;
    bool any = false;
    for (unsigned i = t ? t->nbig : 0; i--; )
        if (t->big[i].h == h && t->big[i].gen == h->gen) {
            xchunk *c = xtb_remove(t, i).c;
            if (xh_clear_inuse_for_release(c)) xh_release(h, c);
            any = true;
        }
    return any;
}
/* Verify free chunk `c` and any split remainder header/links/footer are writable before unlinking (lock held). */
static inline bool xh_can_take(xchunk *c, size_t need, size_t *csz_out)
{
    size_t m = 0, csz = 0;
    if (!xh_peek_csize(c, &m, &csz) || (m & XH_INUSE) || csz < need) return false;
    if (!tt_poke(&c->size, m)) return false;
    if (csz - need >= XMIN) {
        uint8_t *r = (uint8_t *)c + need;
        if ((!xh_page_same(c, r) && !tt_touch_write_byte(r))
            || (!xh_page_same(c, r + XMIN - 1) && !tt_touch_write_byte(r + XMIN - 1)))
            return false;
        size_t *ft = (size_t *)((uint8_t *)c + csz) - 1;
        if (!xh_page_same(c, ft) && !tt_poke(ft, csz)) return false;
    }
    if (csz_out) *csz_out = csz;
    return true;
}
/* the first chunk of bin b that has `need` bytes, if it is among the first `looks` (lock held).
 * Per-bin max_sz upper bound rejects impossible requests across all bins in O(1) without thrashing. */
static xchunk *xh_fit(xheap *h, unsigned b, size_t need, size_t looks)
{
    xh_bins *lb = h->lbin;
    if (need > lb->bin_max[b]) return NULL;
    xchunk *prev = NULL;
    xseg *s = NULL;
    size_t max_seen = 0;
    for (xchunk *x = lb->bins[b], *xn = NULL; x; prev = x, x = xn) {
        if (!looks--) return NULL;
        size_t xm = 0, xsz = 0;
        xchunk *xp = NULL;
        if (!(s = xh_find_seg(h, x, s)) || !xh_peek_csize(x, &xm, &xsz) || (xm & XH_INUSE)
            || !xh_peek_ptr(&xh_prevf(x), &xp) || xp != prev || !xh_peek_ptr(&xh_nextf(x), &xn)) {
            xh_corrupt_log("xh_take(walk)", h, x);
            if (prev && tt_poke(&xh_nextf(prev), (xchunk *)NULL)) break;
            lb->bins[b] = NULL;
            lb->map[b / 64] &= ~(1ull << (b % 64));
            max_seen = 0;
            break;
        }
        if (xsz > max_seen) max_seen = xsz;
        if (xsz >= need && xh_can_take(x, need, NULL)) return x;
    }
    lb->bin_max[b] = max_seen;
    return NULL;
}
/* Detach an unwritable/corrupt bin head, advancing to the first writable successor or clearing the bin (lock held). */
static void xh_detach_bin_head(xheap *h, unsigned b, xchunk *c)
{
    xh_bins *lb = h->lbin;
    if (lb->bins[b] == c) {
        xchunk *next = NULL;
        for (int limit = 64; limit && xh_peek_ptr(&xh_nextf(c), &next) && next && next != c && xh_find_seg(h, next); limit--) {
            if (tt_poke(&xh_prevf(next), (xchunk *)NULL)) { lb->bins[b] = next; return; }
            c = next;
        }
    }
    lb->bins[b] = NULL;
    lb->map[b / 64] &= ~(1ull << (b % 64));
    lb->bin_max[b] = 0;
}
/* a chunk of `need` bytes from the heap itself, under its lock; NULL when there is no room. */
__attribute__((noinline)) static xchunk *xh_take(xheap *h, size_t need, size_t n, bool *fresh_out)
{
    alignas(tt::UnwindUndo) unsigned char commit_undo_buf[sizeof(tt::UnwindUndo)];
    tt::UnwindUndo *commit_undo = nullptr;
    if (__builtin_expect(h->commit_routine != nullptr, 0)) {
        tt_undo_left();
        commit_undo = new (commit_undo_buf) tt::UnwindUndo(nullptr, xh_commit_undo, /*at_end=*/true);
    }
    struct CommitUndoGuard {
        tt::UnwindUndo *&u;
        __attribute__((always_inline)) ~CommitUndoGuard() { if (__builtin_expect(u != nullptr, 0)) u->~UnwindUndo(); }
    } commit_undo_guard{ commit_undo };
    unsigned b = xh_bin(need);
    xh_held taken = xh_enter(h);
    xchunk *c = NULL;
    bool fresh = false;
    if (__atomic_load_n(&h->given, __ATOMIC_RELAXED)) xh_take_given(h);
    if (need < XFAST_MAX) {   /* a freed chunk of this size, as it was */
        while ((c = h->fast[need >> XSHIFT])) {
            xchunk *fn = NULL;
            if (!xh_peek_ptr(&xh_fast_next(c), &fn)) { h->fast[need >> XSHIFT] = NULL; break; }
            h->fast[need >> XSHIFT] = fn; h->fast_room += need;
            if (xh_revive_safe(c, n)) {
                xh_leave(h, taken);
                if (fresh_out) *fresh_out = false;
                return c;
            }
        }
    }
    const bool one_size = need < XFAST_MAX;
    if (one_size && __builtin_expect(!h->fast_max, 0)) xh_fast_again(h, need);
    unsigned retries = 0;
search:
    unsigned from_bin = b;
    c = h->lbin->bins[b];
    if (c && !one_size) c = xh_fit(h, b, need, 16);
    if (!c) { int nb = xh_next_bin(h, b + 1); if (nb >= 0) { c = h->lbin->bins[nb]; from_bin = (unsigned)nb; } }   /* every chunk there is bigger */
    if (!c && !one_size) c = xh_fit(h, b, need, (size_t)-1);   /* the heap grows only when none fits */
    if (!c && h->fast_room != h->fast_max) { xh_consolidate(h); goto search; }
    if (!c && xtb_drain(h)) goto search;
    if (!c) { c = xh_grow_commit(h, need, taken, commit_undo); from_bin = XNBINS; }
    if (taken == XH_NONE) return NULL;
    if (!c) c = xh_grow(h, need, &fresh, taken, commit_undo);
    if (taken == XH_NONE) return NULL;
    if (!c) { xh_leave(h, taken); return NULL; }
    size_t free_sz = 0;
    if (!xh_can_take(c, need, &free_sz) || !xh_unlink(h, c)) {
        if (from_bin < XNBINS) {
            xh_detach_bin_head(h, from_bin, c);
            if (++retries <= 64) goto search;
        }
        c = xh_grow(h, need, &fresh, taken, commit_undo);
        if (taken == XH_NONE) return NULL;
        if (!c || !xh_can_take(c, need, &free_sz) || !xh_unlink(h, c)) { xh_leave(h, taken); return NULL; }
    }
    if (h->spare && c == xh_first(h->spare, h)) h->spare = NULL;   /* the spare is in use again */
    size_t csz = xh_split_raw(h, c, free_sz, need);
    if (!xh_set_inuse_safe(c, csz, n, h, false)) { xh_leave(h, taken); return NULL; }
    (void)xh_try_or_size((xchunk *)((uint8_t *)c + csz), XH_PINUSE);
    xh_leave(h, taken);
    if (fresh_out) *fresh_out = fresh;
    return c;
}
/* a big block, in a segment of its own */
static __attribute__((noinline)) xchunk *xh_take_big(xheap *h, size_t need, size_t n, bool *fresh, size_t room)
{
    xseg *s = xh_map_seg(h, need, fresh, room);
    if (!s) return NULL;
    xh_held taken = xh_enter(h);
    xchunk *c = xh_link_seg(h, s);
    if (c && xh_unlink(h, c)) {
        (void)xh_set_inuse_safe(c, xh_free_size(c), n, h, true);
        (void)xh_try_or_size(xh_fence(s, h), XH_PINUSE);
    } else c = NULL;
    xh_leave(h, taken);
    return c;
}
static inline void *xh_alloc_raw(xheap *h, size_t n, bool zero, size_t room = 0)
{
    if (__builtin_expect(n > (size_t)-1 / 4 || (h->fixed && n > XFIXED_MAX), 0)) return NULL;
    size_t need = xh_need(n);
    xchunk *c;
    xh_tcache *t;
    uint8_t *p;
    bool fresh = false;
    if (need < XALIGN * XTC_CLASSES && (t = xtc_for(h)) && (c = t->bin[need >> XSHIFT])
        && !__atomic_load_n(&h->owner, __ATOMIC_RELAXED)) {   /* this thread's cache; not while a HeapLock holds the heap */
        size_t k = need >> XSHIFT;
        uint32_t seq = t->seq;
        xchunk *next = xh_fast_next(c);
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        if (__builtin_expect(xtc_for(h) == t && t->seq == seq, 1)) {
            t->bin[k] = next; t->n[k]--; t->total--; t->seq = seq + 1;
            if (__builtin_expect(xh_revive_safe(c, n), 1)) {
                p = (uint8_t *)c + XHDR;
                goto got;
            }
        }
    }
    if (need > XFIXED_MAX && !h->fixed) c = xh_take_big(h, need, n, &fresh, room);
    else if (need < XTB_MIN || __atomic_load_n(&h->waits, __ATOMIC_RELAXED) < XTB_WAITS || !(c = xtb_take(h, need, n))) c = xh_take(h, need, n, &fresh);
    if (!c) return NULL;
    p = (uint8_t *)c + XHDR;
got:
    if (zero || fresh) {
        if (fresh) {
            /* xh_grow's anonymous pages are kernel-zeroed; only xh_link wrote nextf/prevf and the chunk end footer (a big block
             * may grow over that: heap_zero_grown) */
            ((size_t *)p)[0] = 0;
#ifdef __x86_64__
            ((size_t *)p)[1] = 0;
#endif
            ((size_t *)((uint8_t *)c + xh_csize(c)))[-1] = 0;
        } else {
            heap_zero(p, (n + sizeof(void *) - 1) & ~(sizeof(void *) - 1));
        }
    }
    return p;
}
static inline void *xh_alloc(xheap *h, size_t n, bool zero)
{
    return xh_alloc_raw(h, n, zero || tt_proton_heap_zero);
}
static void xh_unlink_seg(xheap *h, xseg *s)
{
    h->walk_seg = NULL;
    if (s->hdr_off == XSEG) xh_not_roomy(h, s);
    if (h->spare == s) h->spare = NULL;
    s->prev->next = s->next;
    (s->next ? s->next : &h->seg0)->prev = s->prev;
    unsigned at = xh_segs_upto(h, (uintptr_t)xh_seg_base(s, h));   /* (the one behind it) */
    memmove(h->segs + at - 1, h->segs + at, (h->nsegs-- - at) * sizeof *h->segs);
    s->prev = NULL;
    s->next = h->dead_segs;
    h->dead_segs = s;
}
/* a chunk back into the bins, merged with free neighbours; an extra segment that empties goes back, but one
 * spare (lock held) */
static void xh_release(xheap *h, xchunk *c)
{
    xseg *seg = xh_find_seg(h, c);
    if (!seg) { xh_corrupt_log("xh_release(seg)", h, c); return; }
    if (xh_seg_is_vblk(seg, h)) {
        /* Dedicated vblk segment: always unlinked and MEM_RELEASE'd; never touch trailing fence page. */
        xh_unlink_seg(h, seg);
        return;
    }
    uintptr_t lo = (uintptr_t)xh_first(seg, h), hi = (uintptr_t)xh_fence(seg, h);
    size_t cm = 0, sz = 0;
    if (!xh_peek_csize(c, &cm, &sz) || sz < XMIN || (sz & (XALIGN - 1)) || sz > hi - (uintptr_t)c) {
        xh_corrupt_log("xh_release(hdr)", h, c);
        return;
    }
    xchunk *nx = (xchunk *)((uint8_t *)c + sz);
    size_t c_flags = cm & (XH_PINUSE | XH_FIRST);
    if (!(c_flags & XH_PINUSE) && !(c_flags & XH_FIRST)) {
        size_t psz = 0;
        bool prev_read = peek_inline((const size_t *)c - 1, &psz);
        if (prev_read && psz >= XMIN && (psz & (XALIGN - 1)) == 0 && psz <= (uintptr_t)c - lo) {
            xchunk *pv = (xchunk *)((uint8_t *)c - psz);
            size_t pm = 0, pvsz = 0;
            bool pv_writable = xh_peek_csize(pv, &pm, &pvsz) && pvsz == psz && !(pm & XH_INUSE)
                && tt_poke(&pv->size, pm)
                && (xh_page_same(pv, (uint8_t *)pv + XMIN - 1) || tt_touch_write_byte((uint8_t *)pv + XMIN - 1));
            if (pv_writable && xh_unlink(h, pv)) {
                sz += psz;
                c = pv;
                c_flags = pm & (XH_PINUSE | XH_FIRST);
            } else {
                c_flags |= XH_PINUSE;
                (void)xh_try_or_size(c, XH_PINUSE);
            }
        } else {
            if (prev_read) xh_corrupt_log("xh_release(prev)", h, c);
            c_flags |= XH_PINUSE;
            (void)xh_try_or_size(c, XH_PINUSE);
        }
    }
    if ((uintptr_t)nx < hi) {
        size_t nm = 0, nsz = 0;
        if (xh_peek_csize(nx, &nm, &nsz) && !(nm & XH_INUSE)) {
            if (nsz >= XMIN && (nsz & (XALIGN - 1)) == 0 && nsz <= hi - (uintptr_t)nx
                && tt_poke(&nx->size, nm) && tt_poke((size_t *)((uint8_t *)nx + nsz) - 1, nsz)
                && xh_unlink(h, nx))
                sz += nsz;
        }
    }
    if (!tt_poke(&c->size, sz | c_flags)) return;
    nx = (xchunk *)((uint8_t *)c + sz);
    size_t nxm = 0, nxsz = 0;
    bool nx_ok = (uintptr_t)nx <= hi && xh_peek_csize(nx, &nxm, &nxsz);
    bool nx_inuse = nx_ok && (nxm & XH_INUSE);
    if (nx_inuse) (void)xh_try_and_size(nx, ~XH_PINUSE);
    bool empty = (c_flags & XH_FIRST) && (uintptr_t)nx == hi && (!nx_ok || !nxsz);
    xseg *s = empty ? seg : NULL;
    if (s == &h->seg0) s = NULL;   /* the heap's own segment stays */
    if (s && !s->committing && (h->spare || s->reserved > h->keep || (s->hdr_off && s->hdr_off != XSEG))) {
        xh_unlink_seg(h, s);
    } else if (!xh_link(h, c)) {
        if (s && !s->committing) xh_unlink_seg(h, s);
        else if (nx_inuse) (void)xh_try_or_size(nx, XH_PINUSE);
    } else if (s && !s->committing) {
        h->spare = s;
    }
}
/* the fast lists into the bins: when an allocation finds no free chunk, for HeapCompact, HeapValidate, HeapWalk (lock held) */
static void xh_consolidate(xheap *h)
{
    if (__atomic_load_n(&h->given, __ATOMIC_RELAXED)) xh_take_given(h);
    for (int i = 0; i < 64 && h->fast_room < h->fast_max; i++)
        for (xchunk *c = h->fast[i], *n = NULL; c; c = n) {
            size_t cm = 0, csz = 0;
            if (!xh_find_seg(h, c) || !xh_peek_csize(c, &cm, &csz) || !(cm & XH_INUSE)
                || !xh_peek_ptr(&xh_fast_next(c), &n) || h->fast_room >= h->fast_max) {
                xh_corrupt_log("xh_consolidate", h, c);
                break;
            }
            h->fast_room += csz;
            if (xh_clear_inuse_for_release(c)) xh_release(h, c);
        }
    memset(h->fast, 0, sizeof h->fast);
    h->fast_room = h->fast_max;
}
__attribute__((noinline)) static DWORD xh_free_locked(xheap *h, xchunk *c, void *p)
{
    (void)p;
    for (;;) {
        xh_held taken = xh_enter(h);
        size_t m = 0, mg = 0;
        if (__builtin_expect(!peek_inline(&c->size, &m), 0)) {
            xh_leave(h, taken);
            tt_raise_guest_fault(false);
            continue;
        }
        if (m & XH_VBLK) {
            if (__builtin_expect(!peek_inline(&xh_vblk(c)->magic, &mg), 0)) {
                xh_leave(h, taken);
                tt_raise_guest_fault(false);
                continue;
            }
            if (!mg) { xh_leave(h, taken); return ERROR_INVALID_PARAMETER; }   /* (no magic: xh_resize_in_place) */
        } else if (__builtin_expect((m & XH_INUSE) && !xh_page_same(c, (uint8_t *)c + XMIN - 1), 0)) {
            bool live = false;
            if (!xh_peek_live(c, &live)) {
                xh_leave(h, taken);
                tt_raise_guest_fault(false);
                continue;
            }
            if (live && !tt_touch_write_byte((uint8_t *)c + XMIN - 1)) {
                xh_leave(h, taken);
                tt_raise_guest_fault(true);
                continue;
            }
        }
        int cleared = xh_try_clear_live_safe(c);
        if (__builtin_expect(cleared < 0, 0)) {
            xh_leave(h, taken);
            tt_raise_guest_fault(cleared == -1);
            continue;
        }
        if (__builtin_expect(!cleared, 0)) {
            xh_leave(h, taken);
            return ERROR_INVALID_PARAMETER;
        }
        size_t sz = 0;
        if (__builtin_expect(xh_peek_csize(c, &m, &sz), 1))
            xh_unused(h, c, sz);
        xh_leave(h, taken);
        return 0;
    }
}
__attribute__((noinline)) static DWORD xh_free_locked_claimed(xheap *h, xchunk *c)
{
    xh_held taken = xh_enter(h);
    size_t m = 0, sz = 0;
    if (__builtin_expect(xh_peek_csize(c, &m, &sz), 1))
        xh_unused(h, c, sz);
    xh_leave(h, taken);
    return 0;
}
static inline xheap *xh_chunk_heap(const void *p)
{
    const xchunk *c = xh_chunk(p);
    size_t m = 0;
    if (!peek_inline(&c->size, &m) || !(m & XH_INUSE)) return NULL;
    if (m & XH_VBLK) {
        size_t hw = 0;
        if (!peek_inline((const size_t *)&xh_vblk(c)->heap, &hw)) return NULL;
        return xheap_lookup((HANDLE)(uintptr_t)hw);
    }
#ifdef __x86_64__
    size_t d = m ^ xchunk_tag(c);
    return xheap_lookup((HANDLE)((d >> 33) << 16));
#else
    size_t m1 = 0;
    if (!peek_inline(&c->meta, &m1)) return NULL;
    size_t d1 = m1 ^ xchunk_tag1(c);
    return xheap_lookup((HANDLE)((d1 >> 16) << 16));
#endif
}
static WINAPI __attribute__((noinline, cold)) bool xh_match_live(const void *p, size_t w, xheap **out_h = NULL)
{
    if (((uintptr_t)p & (XALIGN - 1)) != 0) return false;
    const xchunk *c = xh_chunk(p);
#ifdef __x86_64__
    size_t d = w ^ xchunk_tag(c);
    if ((d & (XH_INUSE | XH_LIVE)) != (XH_INUSE | XH_LIVE)) return false;
    if (d & XH_VBLK) {
        size_t mg = 0, hw = 0;
        if (!peek_inline(&xh_vblk(c)->magic, &mg) || mg != xheap_magic(p)) return false;
        if (!peek_inline((const size_t *)&xh_vblk(c)->heap, &hw)) return false;
        xheap *h = xheap_lookup((HANDLE)(uintptr_t)hw);
        if (!h) return false;
        if (out_h) *out_h = h;
        return true;
    }
    size_t csz = ((d >> 4) & 0x1FFFFu) << 4;
    size_t slack = (d >> 21) & 0x7FFu;
    if (csz < XMIN || slack > csz) return false;
    xheap *h = xheap_lookup((HANDLE)((d >> 33) << 16));
    if (!h) return false;
    if (out_h) *out_h = h;
    return true;
#else
    size_t d1 = w ^ xchunk_tag1(c);
    if (!(d1 & XH_LIVE)) return false;
    size_t m0 = 0;
    if (!peek_inline(&c->size, &m0) || !(m0 & XH_INUSE)) return false;
    if (m0 & XH_VBLK) {
        if (d1 != (XH_LIVE | 2u)) return false;
        size_t mg = 0, hw = 0;
        if (!peek_inline(&xh_vblk(c)->magic, &mg) || mg != xheap_magic(p)) return false;
        if (!peek_inline((const size_t *)&xh_vblk(c)->heap, &hw)) return false;
        xheap *h = xheap_lookup((HANDLE)(uintptr_t)hw);
        if (!h) return false;
        if (out_h) *out_h = h;
        return true;
    }
    size_t d0 = m0 ^ xchunk_tag0(c);
    if ((d0 >> 22) != 0) return false;
    size_t csz = ((d0 >> 4) & 0x3FFFFu) << 3;
    size_t slack = (d1 >> 1) & 0x7FFFu;
    if (csz < XMIN || slack > csz) return false;
    xheap *h = xheap_lookup((HANDLE)((d1 >> 16) << 16));
    if (!h) return false;
    if (out_h) *out_h = h;
    return true;
#endif
}
static WINAPI DWORD xh_free(void *p)
{
    xchunk *c = xh_chunk(p);
    xheap *h = xh_chunk_heap(p);
    if (__builtin_expect(!h, 0)) return ERROR_INVALID_PARAMETER;
    size_t sz = xh_csize(c);
    if (sz < XALIGN * XTC_CLASSES && !h->fixed && !(h->flags & 1) && !__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE)) {
        if (__builtin_expect(!xh_try_clear_live(c), 0))
            return ERROR_INVALID_PARAMETER;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        size_t k = sz >> XSHIFT;
        xh_tcache *t;
        if (__builtin_expect(!__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE)
            && ((t = xtc_for(h)) || (t = xtc_switch(h))) && t->n[k] < xtc_cap(sz), 1)) {
            uint32_t seq = t->seq;
            xh_fast_next(c) = t->bin[k];
            __atomic_signal_fence(__ATOMIC_ACQ_REL);
            if (__builtin_expect(xtc_for(h) == t && t->seq == seq, 1)) {
                t->bin[k] = c; t->n[k]++; t->total++; t->misses = 0; t->seq = seq + 1;
                return 0;
            }
        }
        return xh_free_locked_claimed(h, c);
    }
    if (sz >= XTB_MIN && __atomic_load_n(&h->waits, __ATOMIC_RELAXED) >= XTB_WAITS)
        if (int e = xtb_put(h, c, sz); e >= 0) return (DWORD)e;
    return xh_free_locked(h, c, p);
}
static inline bool xh_span_writable(void *p, size_t n)
{
    return tt_touch_write_byte(p) && tt_touch_write_byte((uint8_t *)p + n - 1);
}
/* the address space for a block that has to move to become larger: half its size again, so that one that grows in small steps
 * moves a few times and not at every page. A program with less than 4 GB needs its address space itself: an eighth, and only
 * for a block that does grow in small steps (bug: VirtualAlloc found no room beside some blocks that had grown once) */
static size_t xh_room(size_t old, size_t n)
{
    if (n <= old || xh_need(n) <= XFIXED_MAX) return 0;
    if (tt_vm_place_top() > 0xFFFFFFFFu) return n / 2;
    return n - old > n / 8 ? 0 : n / 8;
}
/* a big block gets pages of its segment that were only reserved, 64 KiB at least; drops h->lock during MEM_COMMIT */
static bool xh_commit_more(xheap *h, xseg *s, xchunk *c, void *p, size_t need, xh_held &taken)
{
    size_t size = (XVBLK_OFF + need + XFENCE + 0xFFFF) & ~(size_t)0xFFFF;
    if (size > s->reserved || !xh_span_writable(xh_fence(s, h), XFENCE)) return false;
    size_t mg = 0;
    if (!peek_inline(&xh_vblk(c)->magic, &mg) || !mg || !xh_offlock_try_enter(h)) return false;
    uint8_t *commit_addr = s->base + s->size;
    size_t commit_len = size - s->size;
    DWORD prot = xh_prot(h->flags), err = 0;
    /* Clear vblk magic while h->lock is dropped so concurrent HeapFree/HeapReAlloc reject it; offlock pins h/s against HeapDestroy. */
    if (!tt_poke<true>(&xh_vblk(c)->magic, (size_t)0)) { xh_offlock_leave(h); return false; }
    tt_nosuspend_enter();
    xh_leave(h, taken);
    bool ok = tt_virtual_alloc(commit_addr, commit_len, MEM_COMMIT, prot, &err) != NULL;
    if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
        (void)tt_poke<true>(&xh_vblk(c)->magic, xheap_magic(p));
        xh_offlock_leave(h);
        tt_nosuspend_leave();
        taken = XH_NONE;
        return false;
    }
    taken = xh_enter(h);
    if (__atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE) & XH_DYING) {
        (void)tt_poke<true>(&xh_vblk(c)->magic, xheap_magic(p));
        xh_leave(h, taken);
        xh_offlock_leave(h);
        tt_nosuspend_leave();
        taken = XH_NONE;
        return false;
    }
    (void)tt_poke<true>(&xh_vblk(c)->magic, xheap_magic(p));
    xh_offlock_leave(h);
    tt_nosuspend_leave();
    if (!ok || !tt_poke_zero((void *)xh_fence(s, h), XFENCE)) return false;   /* it is inside the block now, whose new pages are zero */
    s->size = size;
    (void)tt_poke(&xh_vblk(c)->csize, size - XVBLK_OFF - XFENCE);
    xh_set_fence(xh_fence(s, h), XH_PINUSE);
    return true;
}
/* resize without moving: shrink, or grow into a free chunk after it. commit: or into what a big block has reserved, which
 * HEAP_REALLOC_IN_PLACE_ONLY does not do: Windows fails it at the end of the block's pages.
 * hdr_fault_out (optional): set to +1 (write) or -1 (read) if c's own header page was protected. */
static bool xh_resize_in_place(void *p, size_t n, bool commit, int *hdr_fault_out = nullptr)
{
    if (n > (size_t)-1 / 4) return false;
    xchunk *c = xh_chunk(p);
    xheap *h = xh_chunk_heap(p);
    if (!h || (h->fixed && n > XFIXED_MAX)) return false;
    size_t need = xh_need(n);
    xh_held taken = xh_enter(h);
    size_t cm = 0, csz = 0;
    if (!xh_peek_csize(c, &cm, &csz)) {
        if (hdr_fault_out) *hdr_fault_out = -1;
        xh_leave(h, taken);
        return false;
    }
    if (!tt_poke(&c->size, cm)) {
        if (hdr_fault_out) *hdr_fault_out = 1;
        xh_leave(h, taken);
        return false;
    }
    xseg *seg = xh_find_seg(h, c);
    bool is_vblk = seg && xh_seg_is_vblk(seg, h);
    if (!is_vblk && need > XFIXED_MAX) { xh_leave(h, taken); return false; }
    if (is_vblk) {
        size_t mg = 0;
        if (!peek_inline(&xh_vblk(c)->magic, &mg) || !mg) { xh_leave(h, taken); return false; }
    }
    if (commit && is_vblk && need > csz) {
        bool grew = xh_commit_more(h, seg, c, p, need, taken);
        if (taken == XH_NONE) return false;
        if (grew && !xh_peek_csize(c, &cm, &csz)) { xh_leave(h, taken); return false; }
    }
    if (need > csz) {
        xchunk *nx = (xchunk *)((uint8_t *)c + csz);
        if (!xh_span_writable(nx, sizeof(xchunk))) { xh_leave(h, taken); return false; }
        size_t nxm = 0, nxsz = 0;
        bool nx_live = true;
        if (xh_peek_csize(nx, &nxm, &nxsz) && (nxm & XH_INUSE) && nxsz && xh_peek_live(nx, &nx_live) && !nx_live) {   /* freed: in this thread's cache or a fast list */
            size_t k = nxsz >> XSHIFT;
            if (xh_tcache *t = xtc_for(h); t && k < XTC_CLASSES) {
                for (xchunk **pp = &t->bin[k], *cur = *pp; cur; ) {
                    xchunk *fn = NULL;
                    if (!xh_peek_ptr(&xh_fast_next(cur), &fn)) break;
                    if (cur == nx) {
                        if (pp == &t->bin[k]) *pp = fn;
                        else if (!tt_poke(pp, fn)) break;
                        t->n[k]--; t->total--; t->seq++;
                        if (xh_clear_inuse_for_release(nx)) xh_release(h, nx);
                        break;
                    }
                    pp = &xh_fast_next(cur);
                    cur = fn;
                }
            }
            if (nxsz >= XTB_MIN) xtb_drain(h);
            if (nx == (xchunk *)((uint8_t *)c + csz) && xh_peek_csize(nx, &nxm, &nxsz) && (nxm & XH_INUSE)
                && (h->fast_room != h->fast_max || __atomic_load_n(&h->given, __ATOMIC_RELAXED))) xh_consolidate(h);
            nx = (xchunk *)((uint8_t *)c + csz);
            if (!xh_span_writable(nx, sizeof(xchunk))) { xh_leave(h, taken); return false; }
        }
        if (!xh_peek_csize(nx, &nxm, &nxsz) || (nxm & XH_INUSE) || csz + nxsz < need || !xh_span_writable(nx, XMIN)) { xh_leave(h, taken); return false; }
        size_t total = csz + nxsz;
        xchunk *end_c = (xchunk *)((uint8_t *)c + total);
        if (!xh_span_writable(end_c, sizeof(xchunk))) { xh_leave(h, taken); return false; }
        if (total - need >= XMIN) {
            if (!xh_span_writable((uint8_t *)c + need, XMIN) ||
                !tt_touch_write_byte((uint8_t *)end_c - sizeof(size_t))) { xh_leave(h, taken); return false; }
            size_t em = 0, esz = 0;
            if (xh_peek_csize(end_c, &em, &esz) && !(em & XH_INUSE)) {
                xchunk *nnx = (xchunk *)((uint8_t *)end_c + esz);
                if (!xh_span_writable(end_c, XMIN) || !xh_span_writable(nnx, sizeof(xchunk)) ||
                    !tt_touch_write_byte((uint8_t *)nnx - sizeof(size_t))) { xh_leave(h, taken); return false; }
            }
        }
        if (!xh_unlink(h, nx)) { xh_leave(h, taken); return false; }
        csz = xh_split_raw(h, c, total, need);
        (void)xh_set_inuse_safe(c, csz, n, h, false);
        (void)xh_try_or_size((xchunk *)((uint8_t *)c + csz), XH_PINUSE);
        xh_leave(h, taken);
        return true;
    }
    if (is_vblk) {
        size_t seg_hdr = xh_seg_hdr(seg, h);
        size_t new_commit = (seg_hdr + need + XFENCE + 0xFFFu) & ~(size_t)0xFFFu;
        size_t cur_usz = 0;
        if (xh_peek_user_size(p, &cur_usz) && n < cur_usz && new_commit < seg->size) {   /* (bug: also when it grew: the next step had no room and copied it) */
            uint8_t *base = xh_seg_base(seg, h);
            if (!xh_span_writable(base + new_commit - XFENCE, sizeof(xchunk)) || !xh_offlock_try_enter(h)) { xh_leave(h, taken); return false; }
            const size_t old_commit = seg->size, old_reserved = seg->reserved;
            seg->size = new_commit;
            /* a program with less than 4 GB needs the address space (bug: 64 MB made 20 KB kept all of it) */
            if (const size_t units = (new_commit + 0xFFFF) & ~(size_t)0xFFFF; tt_vm_place_top() <= 0xFFFFFFFFu && units < old_reserved / 2) seg->reserved = units;
            const size_t reserved = seg->reserved;
            size_t new_csz = new_commit - seg_hdr - XFENCE;
            (void)xh_set_inuse_safe(c, new_csz, n, h, true);
            xh_set_fence(xh_fence(seg, h), XH_PINUSE);
            /* the pages go when the lock is free (bug: every large allocation of the process waited for them). Another thread that
             * wrongly frees or resizes the block meanwhile finds none here; offlock + nosuspend pins h/seg against concurrent HeapDestroy */
            (void)tt_poke<true>(&xh_vblk(c)->magic, (size_t)0);
            tt_nosuspend_enter();
            xh_leave(h, taken);
            if (__builtin_expect(xh_map_pause, 0)) usleep(xh_map_pause * 1000);
            if (reserved < old_reserved) tt_virtual_free(base + reserved, old_reserved - reserved, MEM_RELEASE);
            if (const size_t end = std::min(old_commit, reserved); end > new_commit) tt_virtual_free(base + new_commit, end - new_commit, MEM_DECOMMIT);
            (void)tt_poke<true>(&xh_vblk(c)->magic, xheap_magic(p));
            xh_offlock_leave(h);
            tt_nosuspend_leave();
            return true;
        }
        (void)xh_set_user_size_safe(p, n);
    } else {
        if (csz - need >= XMIN) {
            xchunk *nx = (xchunk *)((uint8_t *)c + csz);
            if (!xh_span_writable((uint8_t *)c + need, XMIN) || !xh_span_writable(nx, sizeof(xchunk)) ||
                !tt_touch_write_byte((uint8_t *)nx - sizeof(size_t))) { xh_leave(h, taken); return false; }
            size_t nxm = 0, nxsz = 0;
            if (xh_peek_csize(nx, &nxm, &nxsz) && !(nxm & XH_INUSE)) {
                xchunk *nnx = (xchunk *)((uint8_t *)nx + nxsz);
                if (!xh_span_writable(nx, XMIN) || !xh_span_writable(nnx, sizeof(xchunk)) ||
                    !tt_touch_write_byte((uint8_t *)nnx - sizeof(size_t))) { xh_leave(h, taken); return false; }
            }
        }
        size_t new_csz = xh_split_raw(h, c, csz, need);
        (void)xh_set_inuse_safe(c, new_csz, n, h, false);
    }
    xh_leave(h, taken);
    return true;
}
/* ---- Windows LFH segregated small-size-class slabs (<= 16 KiB) for the process heap ----
 * Each 64 KiB VirtualAlloc slab serves ONE size class exclusively (64 classes covering 16 B..16 KiB
 * with <= 12.5% internal fragmentation). Never splits a large freed chunk into a small size class.
 * Fresh slots are bumped from OS-zeroed pages; freed slots stay in per-thread caches (lock-free), then in magazines per
 * class that change threads whole, then in their slab's bitmap (both under the class's mutex). None of it is kept in the
 * blocks: a program that writes to a block it freed breaks nothing, and a slot nobody has had stays untouched.
 * Strict lock order across the entire heap subsystem:
 *   heaps_lock -> h->lock -> lfh->slabs_lock -> lfh->cls[i].lock
 * (alloc/free never hold slabs_lock and cls[i].lock simultaneously; VirtualAlloc/VirtualFree are
 * always called outside slabs_lock and cls[i].lock.) */
static const size_t LFH_SLAB_SIZE = 65536;    /* 64 KiB, matches VirtualAlloc granularity */
static const size_t LFH_SLOT_HDR  = 16;       /* 16 bytes: [..., n, heap_magic(p)] -> 16B aligned on 64 & 32 bit */
static const size_t LFH_MAX_SIZE  = 16384;    /* Windows LFH 16 KiB cutoff */
static const size_t LFH_NCLASSES  = 64;

struct lfh_slab {
    /* Read-only hot metadata (cache line 0) — never mutated after slab creation. */
    size_t sig;            /* lfh_slab_sig(this) */
    xheap *heap;           /* owning heap */
    uint32_t cls;          /* size class 0..63 */
    uint32_t cap;          /* payload capacity per slot (16..16384) */
    uint32_t stride;       /* LFH_SLOT_HDR + cap (multiple of 16) */
    uint32_t capacity;     /* total slots in this 64 KiB slab */
    unsigned gen;          /* the heap's number */
    /* Lock-mutated state on a separate cache line so slow-path ops do not false-share with lfh_free/HeapReAlloc. */
    alignas(64) lfh_slab *next_avail;  /* doubly-linked avail list (under cls->lock) or dead list */
    lfh_slab *prev_avail;
    lfh_slab *next_all;    /* doubly-linked all-slabs list (under lfh->slabs_lock) */
    lfh_slab *prev_all;
    uint32_t bump;         /* next never-used OS-zeroed slot index (0..capacity) */
    uint32_t used;         /* slots handed out (live + in a thread's cache or a magazine) */
    bool in_avail;
    bool dirty;            /* it was in the heap before: never-used slots are not zero */
    bool exec;             /* HEAP_CREATE_ENABLE_EXECUTE: not for the reserve */
    size_t free_map[LFH_SLAB_SIZE / 32 / (8 * sizeof(size_t))];   /* the free slots below bump: bump - used of them */
};
static const uint32_t LFH_MAP_BITS = 8 * sizeof(size_t), LFH_MAP_WORDS = LFH_SLAB_SIZE / 32 / LFH_MAP_BITS;
static const size_t LFH_SLAB_HDR = (sizeof(lfh_slab) + 15) & ~(size_t)15;
static_assert(LFH_SLAB_HDR + 3 * (LFH_SLOT_HDR + LFH_MAX_SIZE) <= LFH_SLAB_SIZE, "LFH 16 KiB slab layout");
static_assert((LFH_SLAB_HDR & 15) == 0 && (LFH_SLOT_HDR & 15) == 0, "LFH 16-byte alignment");

struct lfh_mag;
struct alignas(64) lfh_class {
    pthread_mutex_t lock;
    lfh_slab *avail_head;
    lfh_slab *empty_spare;
    unsigned nlocks;       /* times a call took the lock (TitaniaHeapTest, lfh_trim) */
    uint32_t depot_slabs;  /* the slabs its magazines are from, counted once for each */
    lfh_mag *depot;        /* magazines a thread had no use for: full, but any may have given some to threads that want few (its slabs count in full until it is empty or taken) */
    uint32_t cap;
    uint32_t stride;
    uint32_t capacity;
};

static_assert(offsetof(lfh_class, depot) <= 64, "what a call without a cache needs: one cache line");

struct lfh_state {
    pthread_mutex_t slabs_lock;
    lfh_slab *slabs_head;
    lfh_slab *slabs_tail;
    lfh_slab *walk_slab;   /* O(1) HeapWalk LFH slot cursor (cleared on walk start & slab retire) */
    void *walk_ptr;        /* lpData emitted for (walk_slab, walk_slot) */
    uint32_t walk_slot;
    lfh_slab **slab_set;   /* host-side open-addressed active-slab table (slabs_lock, unforgeable O(1) lookup) */
    uint32_t slab_set_cap; /* power of 2 */
    uint32_t slab_set_len;
    bool slab_set_incomplete;
    uint32_t depot_slabs;  /* of all depots (atomic) */
    bool kept_empty;       /* there are slabs that emptied during a HeapLock (slabs_lock) */
    lfh_class cls[LFH_NCLASSES];
};
static const uint32_t LFH_RESERVE = 32, LFH_RESERVE_HEAPS = 4;   /* slabs: 2 MiB for each heap, and for how many at most */
static const uint32_t LFH_DEPOT_CLASS = 64, LFH_DEPOT_ALL = 128;   /* slabs that the magazines of a class's depot, and of all of the heap's, may keep: 8 MiB */

static inline uint32_t lfh_slab_hash(const lfh_slab *s, uint32_t mask)
{
    uint64_t v = (uint64_t)(uintptr_t)s >> 16;
    v ^= v >> 17;
    v *= 0xbf58476d1ce4e5b9ull;
    v ^= v >> 31;
    return (uint32_t)v & mask;
}
static void lfh_slab_set_insert(lfh_state *lfh, lfh_slab *s)   /* slabs_lock held */
{
    if (!lfh->slab_set_cap || (uint64_t)(lfh->slab_set_len + 1) * 4 > (uint64_t)lfh->slab_set_cap * 3) {
        uint32_t old_cap = lfh->slab_set_cap;
        uint32_t new_cap = old_cap ? old_cap * 2 : (uint32_t)(4096u / sizeof(lfh_slab *));
        if (new_cap <= old_cap || new_cap > (1u << 26)) { lfh->slab_set_incomplete = true; return; }
        size_t new_sz = (size_t)new_cap * sizeof(lfh_slab *);
        lfh_slab **nt = (lfh_slab **)mmap(NULL, new_sz,
                                          PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (nt == MAP_FAILED) { lfh->slab_set_incomplete = true; return; }
        tt_vm_hide_range(nt, new_sz);
        uint32_t nmask = new_cap - 1;
        if (lfh->slab_set) {
            for (uint32_t k = 0; k < old_cap; k++) {
                if (lfh_slab *e = lfh->slab_set[k]) {
                    uint32_t i = lfh_slab_hash(e, nmask);
                    while (nt[i]) i = (i + 1) & nmask;
                    nt[i] = e;
                }
            }
            size_t old_sz = (size_t)old_cap * sizeof(lfh_slab *);
            tt_vm_unhide_range(lfh->slab_set, old_sz);
            munmap(lfh->slab_set, old_sz);
        }
        lfh->slab_set = nt;
        lfh->slab_set_cap = new_cap;
    }
    if (lfh->slab_set_len + 1 >= lfh->slab_set_cap) { lfh->slab_set_incomplete = true; return; }
    uint32_t mask = lfh->slab_set_cap - 1;
    uint32_t i = lfh_slab_hash(s, mask);
    while (lfh->slab_set[i]) {
        if (lfh->slab_set[i] == s) return;
        i = (i + 1) & mask;
    }
    lfh->slab_set[i] = s;
    lfh->slab_set_len++;
}
static void lfh_slab_set_remove(lfh_state *lfh, lfh_slab *s)   /* slabs_lock held */
{
    if (!lfh->slab_set || !lfh->slab_set_cap) return;
    uint32_t mask = lfh->slab_set_cap - 1;
    uint32_t i = lfh_slab_hash(s, mask);
    while (lfh->slab_set[i]) {
        if (lfh->slab_set[i] == s) {
            lfh->slab_set_len--;
            uint32_t hole = i;
            for (uint32_t j = (hole + 1) & mask; lfh->slab_set[j]; j = (j + 1) & mask) {
                uint32_t h = lfh_slab_hash(lfh->slab_set[j], mask);
                if (((j - h) & mask) >= ((j - hole) & mask)) {
                    lfh->slab_set[hole] = lfh->slab_set[j];
                    hole = j;
                }
            }
            lfh->slab_set[hole] = NULL;
            return;
        }
        i = (i + 1) & mask;
    }
}
static bool lfh_slab_set_contains(const lfh_state *lfh, const lfh_slab *cand)   /* slabs_lock held */
{
    if (lfh->slab_set && lfh->slab_set_cap) {
        uint32_t mask = lfh->slab_set_cap - 1;
        uint32_t i = lfh_slab_hash(cand, mask);
        while (lfh_slab *cur = lfh->slab_set[i]) {
            if (cur == cand) return true;
            i = (i + 1) & mask;
        }
        if (!lfh->slab_set_incomplete) return false;
    }
    for (lfh_slab *t = lfh->slabs_head; t; t = t->next_all)
        if (t == cand) return true;
    return false;
}

static TT_AI size_t lfh_slab_sig(const lfh_slab *s) { return (size_t)0x4C4648534C414253ull ^ (size_t)(uintptr_t)s; }
static TT_AI lfh_slab *lfh_slab_of(const void *p) { return (lfh_slab *)((uintptr_t)p & ~(uintptr_t)(LFH_SLAB_SIZE - 1)); }
static inline uint8_t *lfh_slot_user(const lfh_slab *s, uint32_t idx) { return (uint8_t *)s + LFH_SLAB_HDR + (size_t)idx * s->stride + LFH_SLOT_HDR; }

static TT_AI constexpr uint32_t lfh_class_cap(unsigned ci)
{
    if (ci < 16u) return (ci + 1u) << 4;
    unsigned g = (ci - 16u) >> 3;
    unsigned s = (ci - 16u) & 7u;
    return (256u << g) + (s + 1u) * (32u << g);
}
/* the class of 32 * i + 1 to 32 * i + 32 bytes, above 256 */
static constexpr auto lfh_class_tbl = [] {
    struct { uint8_t c[LFH_MAX_SIZE / 32]; } t = {};
    for (unsigned i = 8, ci = 16; i < LFH_MAX_SIZE / 32; i++) {
        if (32 * i + 32 > lfh_class_cap(ci)) ci++;
        t.c[i] = (uint8_t)ci;
    }
    return t;
}();
static_assert([] {
    for (unsigned n = 257; n <= LFH_MAX_SIZE; n++) { unsigned c = lfh_class_tbl.c[(n - 1) >> 5]; if (lfh_class_cap(c) < n || lfh_class_cap(c - 1) >= n) return false; }
    return true;
}(), "the smallest class that has room");
static TT_AI unsigned lfh_class_of(size_t n)
{
    if (n <= 256) return (unsigned)((n - (n != 0)) >> 4);   /* (n != 0: a carry, no branch) */
    return lfh_class_tbl.c[(n - 1) >> 5];
}
/* Precomputed 32-bit reciprocal table for lfh_valid_slot: exact q = (off * recip) >> 32 for all off < 64 KiB, stride >= 32 (zero divq). */
struct lfh_recip_entry { uint32_t recip, stride; };
static constexpr auto lfh_recip_tbl = [] {
    struct { lfh_recip_entry e[LFH_NCLASSES]; } t = {};
    for (unsigned ci = 0; ci < LFH_NCLASSES; ci++) {
        uint32_t stride = (uint32_t)LFH_SLOT_HDR + lfh_class_cap(ci);
        t.e[ci].stride = stride;
        t.e[ci].recip = (uint32_t)(((1ULL << 32) + stride - 1) / stride);
    }
    return t;
}();
static_assert(lfh_class_cap(3) == 64 && lfh_class_cap(47) == 4096 && lfh_class_cap(55) == 8192 && lfh_class_cap(63) == 16384,
              "LFH tcache class boundaries");
static TT_AI uint32_t lfh_slot_idx(const lfh_slab *s, const void *p)   /* (also for the end of the last slot) */
{
    return (uint32_t)(((uint64_t)(uint32_t)((uintptr_t)p - (uintptr_t)s - LFH_SLAB_HDR - LFH_SLOT_HDR) * lfh_recip_tbl.e[s->cls].recip) >> 32);
}
/* slots in a magazine, of which a thread holds two per class: at first, and once the thread has had to come back often
 * enough. (Each slot can keep a 64 KiB slab from going back to the system, so there are not many however small they are) */
static TT_AI constexpr uint32_t lfh_mag_min(unsigned ci) { uint32_t n = 32768u / lfh_class_cap(ci), m = ci < 4u ? 16u : ci < 32u ? 8u : 4u; return n < m ? n : m; }
static constexpr uint32_t lfh_mag_max(unsigned ci) { uint32_t n = 32768u / lfh_recip_tbl.e[ci].stride, m = lfh_mag_min(ci); return n > 256u ? 256u : n > m ? n : m; }

static inline void lfh_avail_push(lfh_class *c, lfh_slab *s)
{
    if (s->in_avail) return;
    s->prev_avail = NULL;
    s->next_avail = c->avail_head;
    if (c->avail_head) c->avail_head->prev_avail = s;
    c->avail_head = s;
    s->in_avail = true;
}
static inline void lfh_avail_remove(lfh_class *c, lfh_slab *s)
{
    if (!s->in_avail) return;
    if (s->prev_avail) s->prev_avail->next_avail = s->next_avail; else c->avail_head = s->next_avail;
    if (s->next_avail) s->next_avail->prev_avail = s->prev_avail;
    s->prev_avail = s->next_avail = NULL;
    s->in_avail = false;
}

/* A list of free slots in host memory, taken from the end */
struct lfh_mag { uint32_t n, cap, room, slabs; lfh_mag *next; void *slot[]; };   /* room for so many slots, but at cap lfh_free_slow looks which slabs they are from (lfh_mag_scattered counts them) */
static lfh_mag lfh_mag_none;   /* empty and full at once: both ways lead to the slow path */
static lfh_mag *lfh_mag_new(uint32_t room, unsigned ci)
{
    lfh_mag *m = (lfh_mag *)aligned_alloc(64, (sizeof *m + room * sizeof m->slot[0] + 63) & ~(size_t)63);   /* no line in common with another thread's */
    if (m) { m->n = 0; m->cap = lfh_mag_min(ci); m->room = room; m->next = NULL; }
    return m;
}
static inline void lfh_mag_free(lfh_mag *m) { if (m != &lfh_mag_none) free(m); }
/* Are the slots of a magazine from many slabs? Each may be the only one that keeps its slab from going back to the
 * system (bug: 1M blocks of 48 bytes freed in random order left 60 MB), so they are not kept. Few are what a thread has
 * that allocates and frees its own blocks. (The slabs are counted by one of 1024 bits each: some may share one) */
static bool lfh_mag_scattered(lfh_mag *m)
{
    uint32_t seen[32] = {}, slabs = 0;
    uintptr_t last = 0;
    for (uint32_t i = 0; i < m->n; i++) {
        uintptr_t s = (uintptr_t)m->slot[i] >> 16;
        if (s == last) continue;
        last = s;
        uint32_t b = ((uint32_t)s * 0x9E3779B1u) >> 22, bit = 1u << (b % 32);
        slabs += !(seen[b / 32] & bit);
        seen[b / 32] |= bit;
    }
    m->slabs = slabs;
    return slabs > 3 && slabs * 2 > m->n;
}

/* Lock-free per-thread cache of one heap's LFH slots (allocated on host heap, zero guest pollution): per class the
 * magazine in use, a second one that is full or empty, and a run of never-used slots of one slab. A thread has one cache
 * for the process heap and up to LFH_TC_PRIV for private heaps, told apart by the heap's number (gen): the cache of a
 * heap destroyed since is dropped without a look at its slots, whose memory went with the heap.
 * Per class it holds at most three magazines' worth: 48 slots at first (24 above 64 bytes, 6 at 16 KiB: 2.5 MiB should a
 * thread fill all 64 classes), and up to 768 or 96 KiB when it uses the class much. All caches of a thread together grow by
 * at most LFH_TC_GROW from there. */
struct lfh_tcache {
    void **top[LFH_NCLASSES], **end[LFH_NCLASSES];   /* the magazine in use: behind its last slot, and its cap (lfh_tc_use; a lock may have filled it beyond that) */
    lfh_mag *mag[LFH_NCLASSES], *spare[LFH_NCLASSES];
    uint8_t *fresh[LFH_NCLASSES], *fresh_end[LFH_NCLASSES];
    uint16_t want[LFH_NCLASSES];   /* how many slots it takes at once: 0 before its first block of the class, then 1, 2, 4 ... */
    uint16_t trim_n[LFH_NCLASSES];      /* slots in the class's magazines when lfh_trim was here last */
    uint32_t trim_locks[LFH_NCLASSES];  /* c->nlocks when lfh_trim saw a non-empty depot here last */
    unsigned trim_at, trim_tick;
    uint64_t used;   /* the classes with a want: all others are as in a new cache */
    xheap *heap;
};
/* m is the class's magazine in use. The word before its first slot is NULL: that is how lfh_tc_pop finds it empty */
static TT_AI void lfh_tc_use(lfh_tcache *tc, unsigned ci, lfh_mag *m)
{
    static_assert(offsetof(lfh_mag, slot) == offsetof(lfh_mag, next) + sizeof m->next);
    if (m->next) m->next = NULL;   /* (lfh_mag_none is all threads': not written) */
    tc->mag[ci] = m;
    tc->top[ci] = m->slot + m->n;
    tc->end[ci] = m->slot + m->cap;
}
/* the magazine in use with its n, which is not kept up to date; lfh_tc_use after a change to it */
static TT_AI lfh_mag *lfh_tc_mag(lfh_tcache *tc, unsigned ci)
{
    lfh_mag *m = tc->mag[ci];
    uint32_t n = (uint32_t)(tc->top[ci] - m->slot);
    if (m->n != n) m->n = n;
    return m;
}
static const unsigned LFH_TC_PRIV = 8;
static const uint32_t LFH_TC_GROW = 1u << 20;
static __thread lfh_tcache *lfh_tc_p;                   /* the process heap's */
struct lfh_tc_ref { unsigned gen; lfh_tcache *tc; };    /* gen: the number of the heap it is for, 0: none */
static __thread lfh_tc_ref lfh_tc_priv[LFH_TC_PRIV];    /* MRU fast inline private-heap caches */
static __thread lfh_tc_ref *lfh_tc_ovf;                 /* dynamic open-addressed overflow table (gen -> tc) */
static __thread unsigned lfh_tc_ovf_cap;                /* 0 or power of 2 >= 16 */
static __thread unsigned lfh_tc_ovf_n;                  /* live entries in lfh_tc_ovf */
static bool lfh_tc_counts;                              /* TitaniaHeapTest asked for the two */
static unsigned lfh_tc_evictions, lfh_tc_looks;
static __thread uint32_t lfh_tc_grown;                  /* bytes the magazines of all of them may hold above their first size */
static pthread_key_t lfh_tc_key;
static pthread_once_t lfh_tc_once = PTHREAD_ONCE_INIT;

static inline unsigned lfh_ovf_slot(unsigned gen, unsigned mask) { return (gen * 2654435761u) & mask; }
static int lfh_ovf_find(unsigned gen)
{
    if (!lfh_tc_ovf_n) return -1;
    unsigned mask = lfh_tc_ovf_cap - 1u;
    for (unsigned i = lfh_ovf_slot(gen, mask);; i = (i + 1u) & mask) {
        unsigned g = lfh_tc_ovf[i].gen;
        if (!g) return -1;
        if (g == gen) return (int)i;
    }
}
/* Knuth Algorithm R tombstone-free backward-shift erase in lfh_tc_ovf. */
static inline void lfh_ovf_erase_at(unsigned hole)
{
    unsigned mask = lfh_tc_ovf_cap - 1u;
    unsigned cur = hole;
    for (;;) {
        cur = (cur + 1u) & mask;
        if (!lfh_tc_ovf[cur].gen) {
            lfh_tc_ovf[hole] = {};
            lfh_tc_ovf_n--;
            return;
        }
        unsigned home = lfh_ovf_slot(lfh_tc_ovf[cur].gen, mask);
        if (((hole - home) & mask) < ((cur - home) & mask)) {
            lfh_tc_ovf[hole] = lfh_tc_ovf[cur];
            hole = cur;
        }
    }
}
static inline void lfh_ovf_insert_existing(lfh_tc_ref r)
{
    unsigned mask = lfh_tc_ovf_cap - 1u;
    unsigned i = lfh_ovf_slot(r.gen, mask);
    while (lfh_tc_ovf[i].gen) i = (i + 1u) & mask;
    lfh_tc_ovf[i] = r;
    lfh_tc_ovf_n++;
}
static bool lfh_ovf_grow(void)
{
    unsigned ncap = lfh_tc_ovf_cap ? lfh_tc_ovf_cap * 2u : 16u;
    if (ncap < lfh_tc_ovf_cap) return false;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)ncap, sizeof(lfh_tc_ref), &bytes)) return false;
    lfh_tc_ref *nt = (lfh_tc_ref *)calloc(1, bytes);
    if (!nt) return false;
    unsigned nmask = ncap - 1u;
    for (unsigned i = 0; i < lfh_tc_ovf_cap; i++) {
        if (!lfh_tc_ovf[i].gen) continue;
        unsigned pos = lfh_ovf_slot(lfh_tc_ovf[i].gen, nmask);
        while (nt[pos].gen) pos = (pos + 1u) & nmask;
        nt[pos] = lfh_tc_ovf[i];
    }
    free(lfh_tc_ovf);
    lfh_tc_ovf = nt;
    lfh_tc_ovf_cap = ncap;
    return true;
}

static inline uint32_t lfh_mag_extra(unsigned ci, uint32_t cap) { uint32_t m = lfh_mag_min(ci); return cap > m ? 3 * (cap - m) * lfh_recip_tbl.e[ci].stride : 0; }
/* (many threads have one or two blocks of many sizes: nothing is kept for them but what they use) */
static inline uint32_t lfh_tc_magcap(const lfh_tcache *tc, unsigned ci) { uint32_t w = tc->want[ci], m = lfh_mag_min(ci); return w > m ? w : m; }
/* the thread takes n slots of the class at once from now on; false: not more than now, it has no room */
static bool lfh_tc_want(lfh_tcache *tc, unsigned ci, uint32_t n)
{
    uint32_t grown = lfh_tc_grown - lfh_mag_extra(ci, tc->want[ci]) + lfh_mag_extra(ci, n);
    if (n > tc->want[ci] && grown > LFH_TC_GROW) return false;
    lfh_tc_grown = grown;
    tc->want[ci] = (uint16_t)n;
    const uint64_t bit = (uint64_t)1 << ci;
    tc->used = n ? tc->used | bit : tc->used & ~bit;
    return true;
}
/* the thread had to take the class's lock: twice as many next time */
static void lfh_tc_grow(lfh_tcache *tc, unsigned ci)
{
    uint32_t w = tc->want[ci], n = w ? 2 * w : 1;
    lfh_tc_want(tc, ci, n < lfh_mag_max(ci) ? n : lfh_mag_max(ci));
}
/* an empty cache; what it holds is the heap's again or gone with it */
static void lfh_tc_clear(lfh_tcache *tc)
{
    for (uint64_t left = tc->used; left; left &= left - 1) {
        const unsigned ci = (unsigned)__builtin_ctzll(left);
        lfh_mag_free(tc->mag[ci]);
        if (tc->spare[ci] != tc->mag[ci]) lfh_mag_free(tc->spare[ci]);
        lfh_tc_use(tc, ci, tc->spare[ci] = &lfh_mag_none);
        tc->fresh[ci] = tc->fresh_end[ci] = NULL;
        lfh_tc_want(tc, ci, 0);
    }
}
/* the cache this thread has for h, NULL: none */
static lfh_tcache *lfh_tc_have(const xheap *h)
{
    if (h->is_process) return lfh_tc_p;
    unsigned g = h->gen;
    for (const lfh_tc_ref &r : lfh_tc_priv) if (r.gen == g) return r.tc;
    int pos = lfh_ovf_find(g);
    return pos >= 0 ? lfh_tc_ovf[pos].tc : NULL;
}
static lfh_slab *lfh_tc_flush(xheap *h, lfh_tcache *tc, bool slots, bool compact);
/* a private heap's cache back to it, if it is still there (heaps_lock keeps HeapDestroy out; never the heap's lock: xtc_flush) */
static void lfh_tc_give_private(lfh_tc_ref r)
{
    pthread_mutex_lock(&heaps_lock);
    xheap *h = xheap_lookup((HANDLE)r.tc->heap);
    lfh_slab *dead = h && h->gen == r.gen ? lfh_tc_flush(h, r.tc, true, false) : NULL;
    pthread_mutex_unlock(&heaps_lock);
    lfh_free_slabs(dead);
    lfh_tc_clear(r.tc);
}
static void lfh_tc_thread_end(void *)
{
    if (lfh_tcache *tc = lfh_tc_p) {
        lfh_tc_p = NULL;
        lfh_free_slabs(lfh_tc_flush(g_process_heap, tc, true, false));
        lfh_tc_clear(tc);
        free(tc);
    }
    for (lfh_tc_ref &slot : lfh_tc_priv)
        if (lfh_tc_ref r = slot; r.tc) {
            slot = {};
            lfh_tc_give_private(r);
            free(r.tc);
        }
    if (lfh_tc_ref *ovf = lfh_tc_ovf) {
        unsigned cap = lfh_tc_ovf_cap;
        lfh_tc_ovf = NULL;
        lfh_tc_ovf_cap = lfh_tc_ovf_n = 0;
        for (unsigned i = 0; i < cap; i++)
            if (lfh_tc_ref r = ovf[i]; r.tc) {
                lfh_tc_give_private(r);
                free(r.tc);
            }
        free(ovf);
    }
}
static lfh_tcache lfh_tc_empty;                         /* what a new one looks like */
static void lfh_tc_key_init(void)
{
    for (unsigned ci = 0; ci < LFH_NCLASSES; ci++) lfh_tc_use(&lfh_tc_empty, ci, lfh_tc_empty.spare[ci] = &lfh_mag_none);
    pthread_key_create(&lfh_tc_key, lfh_tc_thread_end);
}
static lfh_tcache *lfh_tc_new(void)
{
    pthread_once(&lfh_tc_once, lfh_tc_key_init);
    lfh_tcache *tc = (lfh_tcache *)malloc(sizeof *tc);
    if (!tc) return NULL;
    memcpy(tc, &lfh_tc_empty, sizeof *tc);
    pthread_setspecific(lfh_tc_key, tc);   /* (any value: lfh_tc_thread_end takes all of the thread's caches) */
    return tc;
}
static __thread bool lfh_tc_over;   /* the thread has given its caches back and gets none any more */
static __thread unsigned lfh_tc_calls;   /* calls for a small block of the process heap before the thread had a cache */
/* (bug: a thread that has three blocks in its life, as each has, had a cache made and taken apart for them: a fifth of what it costs) */
static WINAPI __attribute__((noinline, cold)) lfh_tcache *lfh_tc_init(void) { return lfh_tc_over || lfh_tc_calls++ < 8 ? NULL : (lfh_tc_p = lfh_tc_new()); }
/* before the thread's handle is signalled. (Bug: the caches went back when the pthread ended: a program that had waited for its
 * thread and walked the heap then lost the slab it stood in, HeapWalk failed with ERROR_INVALID_PARAMETER) */
void tt_heap_thread_end(void)
{
    lfh_tc_over = true;
    lfh_tc_thread_end(NULL);
    if (xh_tcache *t = xtc_p) { pthread_setspecific(xtc_key, NULL); xtc_thread_end(t); }
}
/* the heap this cache is for was destroyed (read without its lock: it can go at any time) */
static bool lfh_tc_orphan(lfh_tc_ref r)
{
    size_t g;
    return !xheap_lookup((HANDLE)r.tc->heap) || !peek_inline((const size_t *)&r.tc->heap->gen, &g) || (unsigned)g != r.gen;
}
/* Allocate or recycle a cache for a private heap: fills any empty/orphaned inline slot first,
 * otherwise promotes into slot 0 and parks the displaced MRU-tail in the per-thread overflow table
 * without flushing or evicting live private heaps. */
static WINAPI __attribute__((noinline, cold)) lfh_tcache *lfh_tc_make(xheap *h)
{
    if (lfh_tc_over) return NULL;
    if (__builtin_expect(lfh_tc_counts, 0)) __atomic_fetch_add(&lfh_tc_looks, 1, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < LFH_TC_PRIV; i++) {
        if (!lfh_tc_priv[i].gen || lfh_tc_orphan(lfh_tc_priv[i])) {
            lfh_tc_ref r = lfh_tc_priv[i];
            if (r.gen) lfh_tc_give_private(r);
            if (!r.tc && !(r.tc = lfh_tc_new())) return NULL;
            r.gen = h->gen; r.tc->heap = h;
            if (xh_tcache *t = xtc_p) xtc_flush(t);
            memmove(&lfh_tc_priv[1], &lfh_tc_priv[0], i * sizeof lfh_tc_priv[0]);
            lfh_tc_priv[0] = r;
            return r.tc;
        }
    }
    /* All inline slots are live: reclaim any orphaned overflow entries before growing the overflow table. */
    lfh_tcache *recycled = NULL;
    if (lfh_tc_ovf_n && (lfh_tc_ovf_n + 1u) * 2u >= lfh_tc_ovf_cap) {
        for (unsigned i = 0; i < lfh_tc_ovf_cap; ) {
            if (lfh_tc_ovf[i].gen && lfh_tc_orphan(lfh_tc_ovf[i])) {
                lfh_tc_ref dead = lfh_tc_ovf[i];
                lfh_ovf_erase_at(i);
                lfh_tc_give_private(dead);
                if (!recycled) recycled = dead.tc;
                else free(dead.tc);
                continue;
            }
            i++;
        }
    }
    if ((lfh_tc_ovf_n + 1u) * 2u >= lfh_tc_ovf_cap && !lfh_ovf_grow()) {
        if (recycled) free(recycled);
        return NULL;
    }
    lfh_tcache *tc = recycled ? recycled : lfh_tc_new();
    if (!tc) return NULL;
    tc->heap = h;
    if (xh_tcache *t = xtc_p) xtc_flush(t);
    lfh_ovf_insert_existing(lfh_tc_priv[LFH_TC_PRIV - 1]);
    memmove(&lfh_tc_priv[1], &lfh_tc_priv[0], (LFH_TC_PRIV - 1) * sizeof lfh_tc_priv[0]);
    lfh_tc_priv[0] = { h->gen, tc };
    return tc;
}
/* this thread's cache for a private heap that is not the one it used last (WINAPI, and nothing SysV in it: no XMM registers
 * to save) */
static WINAPI TT_NOSP __attribute__((noinline)) lfh_tcache *lfh_tc_switch(xheap *h)
{
    unsigned g = h->gen;
    for (unsigned i = 1; i < LFH_TC_PRIV; i++) {
        if (lfh_tc_ref r = lfh_tc_priv[i]; r.gen == g) {
            for (; i; i--) lfh_tc_priv[i] = lfh_tc_priv[i - 1];
            lfh_tc_priv[0] = r;
            return r.tc;
        }
    }
    if (int pos = lfh_ovf_find(g); pos >= 0) {
        lfh_tc_ref r = lfh_tc_ovf[pos];
        lfh_ovf_erase_at((unsigned)pos);
        lfh_tc_ref tail = lfh_tc_priv[LFH_TC_PRIV - 1];
        if (tail.gen) lfh_ovf_insert_existing(tail);
        for (unsigned i = LFH_TC_PRIV - 1; i > 0; i--) lfh_tc_priv[i] = lfh_tc_priv[i - 1];
        lfh_tc_priv[0] = r;
        return r.tc;
    }
    return lfh_tc_make(h);
}
static TT_AI lfh_tcache *lfh_tc_private(xheap *h)
{
    if (__builtin_expect(lfh_tc_priv[0].gen == h->gen, 1)) return lfh_tc_priv[0].tc;
    return lfh_tc_switch(h);
}

/* The reserve: the last few slabs that emptied, of all heaps, as they are. A program that frees and allocates the same blocks every
 * frame maps, unmaps and faults in nothing for them, also with several heaps (bug: four with 1.5 MB each had room for one). What has
 * no room in it goes back to the system at once, so no later call has much to do and next to nothing stays */
static pthread_mutex_t lfh_reserve_lock = PTHREAD_MUTEX_INITIALIZER;   /* (nothing else is locked under it) */
static lfh_slab *lfh_reserve;   /* linked by next_avail */
static uint32_t lfh_nreserve;
static inline uint32_t lfh_reserve_max(void) { return LFH_RESERVE * std::min(__atomic_load_n(&heaps_live, __ATOMIC_RELAXED), LFH_RESERVE_HEAPS); }
/* one of them; NULL: there are no more than `leave` */
static lfh_slab *lfh_reserve_take(uint32_t leave)
{
    if (!__atomic_load_n(&lfh_reserve, __ATOMIC_RELAXED)) return NULL;
    pthread_mutex_lock(&lfh_reserve_lock);
    lfh_slab *s = lfh_nreserve > leave ? lfh_reserve : NULL;
    if (s) { __atomic_store_n(&lfh_reserve, s->next_avail, __ATOMIC_RELAXED); lfh_nreserve--; }
    pthread_mutex_unlock(&lfh_reserve_lock);
    return s;
}
/* slabs that no heap has any more, when no lock is held: into the reserve or back to the system */
static __attribute__((noinline, cold)) void lfh_free_slabs(lfh_slab *dead)
{
    lfh_slab *out = NULL;
    if (!dead) return;
    const uint32_t max = lfh_reserve_max();
    pthread_mutex_lock(&lfh_reserve_lock);
    for (lfh_slab *next; dead; dead = next) {
        next = dead->next_avail;
        if (lfh_nreserve < max && !dead->exec) {
            __atomic_store_n(&dead->sig, ~lfh_slab_sig(dead), __ATOMIC_RELEASE);   /* no block of its: a stale pointer is bad, never a glibc chunk */
            dead->next_avail = lfh_reserve;
            __atomic_store_n(&lfh_reserve, dead, __ATOMIC_RELAXED);
            lfh_nreserve++;
        } else { dead->next_avail = out; out = dead; }
    }
    pthread_mutex_unlock(&lfh_reserve_lock);
    for (lfh_slab *next; out; out = next) { next = out->next_avail; tt_virtual_free(out, 0, MEM_RELEASE); }
}
/* the reserve but for `leave` slabs back to the system: whether there was more */
static __attribute__((noinline, cold)) bool lfh_reserve_drop(uint32_t leave)
{
    bool any = false;
    for (; lfh_slab *s = lfh_reserve_take(leave); any = true) tt_virtual_free(s, 0, MEM_RELEASE);
    return any;
}
/* Of segments that emptied the last ones are kept, too, 16 MiB for all heaps together, each for the heap it was of (bug: a program
 * that freed and allocated some MB of larger blocks every frame had them unmapped, mapped and faulted in each time) */
static const size_t XH_KEEP = (size_t)16 << 20;
static xseg *xh_kept, *xh_kept_tail;   /* oldest first, under lfh_reserve_lock */
static size_t xh_kept_bytes;
/* segments that no heap has any more, when no lock is held */
static __attribute__((noinline, cold)) void xh_keep(xseg *dead)
{
    xseg *out = NULL;
    DWORD err;
    /* (the program can use them no more than when they are gone. A big block's own segment does go: Windows frees it at once) */
    for (xseg **p = &dead; xseg *s = *p; ) {
        if (s->hdr_off == XSEG && s->reserved <= XH_KEEP && tt_virtual_alloc(s->base, s->size, MEM_COMMIT, 0x01 /* PAGE_NOACCESS */, &err)) { p = &s->next; continue; }
        *p = s->next; s->next = out; out = s;
    }
    if (dead) {
        pthread_mutex_lock(&lfh_reserve_lock);
        while (xseg *s = dead) {
            dead = s->next;
            s->next = NULL;
            if (xh_kept_tail) xh_kept_tail->next = s;
            else __atomic_store_n(&xh_kept, s, __ATOMIC_RELAXED);
            xh_kept_tail = s;
            for (xh_kept_bytes += s->reserved; xh_kept_bytes > XH_KEEP; ) {
                xseg *old = xh_kept;
                __atomic_store_n(&xh_kept, old->next, __ATOMIC_RELAXED);
                if (!old->next) xh_kept_tail = NULL;
                xh_kept_bytes -= old->reserved;
                old->next = out; out = old;
            }
        }
        pthread_mutex_unlock(&lfh_reserve_lock);
    }
    xh_free_dead(out);
}
/* the newest one of the heap with that much room; NULL: none */
static xseg *xh_kept_take(const xheap *h, size_t size)
{
    if (!__atomic_load_n(&xh_kept, __ATOMIC_RELAXED)) return NULL;
    pthread_mutex_lock(&lfh_reserve_lock);
    xseg **at = NULL, *at_prev = NULL, *prev = NULL, *s = NULL;
    for (xseg **p = &xh_kept; *p; prev = *p, p = &(*p)->next)
        if ((*p)->gen == h->gen && (*p)->reserved >= size) { at = p; at_prev = prev; }
    if (at) {
        s = *at;
        __atomic_store_n(at, s->next, __ATOMIC_RELAXED);
        if (!s->next) xh_kept_tail = at_prev;
        xh_kept_bytes -= s->reserved;
        s->next = NULL;
    }
    pthread_mutex_unlock(&lfh_reserve_lock);
    return s;
}
/* the ones of a heap (its number; 0: all) back to the system: whether there were any */
static __attribute__((noinline, cold)) bool xh_kept_drop(unsigned gen)
{
    xseg *out = NULL;
    pthread_mutex_lock(&lfh_reserve_lock);
    xseg *prev = NULL;
    for (xseg **p = &xh_kept; xseg *s = *p; ) {
        if (gen && s->gen != gen) { prev = s; p = &s->next; continue; }
        __atomic_store_n(p, s->next, __ATOMIC_RELAXED);
        xh_kept_bytes -= s->reserved;
        s->next = out; out = s;
    }
    xh_kept_tail = prev;
    pthread_mutex_unlock(&lfh_reserve_lock);
    xh_free_dead(out);
    return out != NULL;
}
static void lfh_drop_empty(xheap *h);
/* no room in the address space: the freed small chunks of the heaps are merged (they were only once the same heap found
 * nothing for a small block) and the magazines in the depots go back to their slabs. What empties goes back to the system or, slabs,
 * into the reserve: whether anything did. Without waiting: a heap somebody is in or holds by HeapLock is left out, and the caller
 * may have one of these locks */
static __attribute__((noinline, cold)) bool xh_merge_all(void)
{
    xseg *out = NULL;
    lfh_slab *empty = NULL;
    if (pthread_mutex_trylock(&heaps_lock)) return false;
    if (xh_tcache *t = xtc_p; t && t->total) { xheap *h = xheap_lookup((HANDLE)t->h); xtc_empty(t, h && h->gen == t->gen ? h : NULL); }
    for (xheap *h = g_process_heap; h; h = h->is_process ? heaps_first : h->next_heap) {
        if (pthread_mutex_trylock(&h->lock)) continue;
        if (h->lfh) lfh_drop_empty(h);
        while (lfh_slab *s = h->dead_lfh_slabs) { h->dead_lfh_slabs = s->next_avail; s->next_avail = empty; empty = s; }
        xh_consolidate(h);
        while (xseg *s = h->dead_segs) { h->dead_segs = s->next; s->next = out; out = s; }
        pthread_mutex_unlock(&h->lock);
    }
    pthread_mutex_unlock(&heaps_lock);
    xh_free_dead(out);
    lfh_free_slabs(empty);
    return out || empty;
}
/* the program's own allocation finds no room (tt_vm_away_wait): whether something of the heaps went back to the system.
 * taken: the address it wants is in use; blocks of private heaps are not merged for that. One heap's share of the empty slabs stays,
 * so that a small block is still to be had when the program has filled its address space (bug: all four shares did, 8 MB) */
bool tt_heap_give_room(bool taken)
{
    bool any = xh_kept_drop(0);
    if (!taken) { any |= xh_merge_all(); any |= lfh_reserve_drop(LFH_RESERVE); }
    return any;
}
/* memory for a heap; when there is no room what the heaps keep goes first, all of the reserve too */
static void *xh_map(size_t size, DWORD type, DWORD prot, bool slab)
{
    DWORD err = 0;
    if (__builtin_expect(xh_map_pause, 0)) usleep(xh_map_pause * 1000);
    auto alloc = [&]() { return slab ? tt_virtual_alloc_slab(size, type, prot, &err) : tt_virtual_alloc(NULL, size, type, prot, &err); };
    if (void *p = alloc()) return p;
    bool any = xh_merge_all();
    any |= lfh_reserve_drop(0);
    any |= xh_kept_drop(0);
    return any ? alloc() : NULL;
}
static inline void lfh_queue_dead_locked(xheap *h, lfh_slab *dead)
{
    if (!dead) return;
    lfh_slab *tail = dead;
    while (tail->next_avail) tail = tail->next_avail;
    tail->next_avail = h->dead_lfh_slabs;
    h->dead_lfh_slabs = dead;
}
/* Take empty slabs out of the heap (strict lock order: h->lock -> slabs_lock). Returns them for lfh_free_slabs when the caller
 * holds no lock; NULL whenever h->lock is currently held (transiently via xh_enter or via user HeapLock): they are queued.
 * While a thread holds HeapLock they stay in the list, for the next blocks of their size or until HeapUnlock: it may be
 * walking the heap, and another thread's HeapFree or end (HeapLock holds up neither on a private heap) took the slab from
 * under it: HeapWalk failed. compact: for HeapCompact and the start of a walk, which want them gone. */
static __attribute__((noinline, cold)) lfh_slab *lfh_retire_slabs_ctx(xheap *h, lfh_slab *dead, bool heap_locked, bool compact)
{
    lfh_state *lfh = h->lfh;
    pthread_mutex_lock(&lfh->slabs_lock);   /* (tt_HeapLock takes it once: a holder that does not see us here is seen; tt_HeapUnlock lets go under it) */
    if (!compact && __atomic_load_n(&h->owner, __ATOMIC_ACQUIRE)) {
        for (lfh_slab *next; dead; dead = next) {
            next = dead->next_avail;
            lfh_class *c = &lfh->cls[dead->cls];
            pthread_mutex_lock(&c->lock);
            lfh_avail_push(c, dead);
            pthread_mutex_unlock(&c->lock);
        }
        lfh->kept_empty = true;
        pthread_mutex_unlock(&lfh->slabs_lock);
        return NULL;
    }
    for (lfh_slab *s = dead; s; s = s->next_avail) {
        if (lfh->walk_slab == s) { lfh->walk_slab = NULL; lfh->walk_ptr = NULL; }
        lfh_slab_set_remove(lfh, s);
        if (s->prev_all) s->prev_all->next_all = s->next_all; else lfh->slabs_head = s->next_all;
        if (s->next_all) s->next_all->prev_all = s->prev_all; else lfh->slabs_tail = s->prev_all;
        s->prev_all = s->next_all = NULL;
        __atomic_store_n(&s->sig, (size_t)0, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&lfh->slabs_lock);
    if (heap_locked) {
        lfh_queue_dead_locked(h, dead);
        dead = NULL;
    } else if (__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE) != 0) {
        tt::UnwindUndo noser_undo(nullptr, heap_noser_active_undo, /*at_end=*/true);
        {
            tt::NoStop ns;
            __atomic_fetch_add(&g_heap_noser_active, 1u, __ATOMIC_SEQ_CST);
            noser_undo.held((void *)1);
        }
        heap_noser_membarrier();
        pthread_mutex_lock(&h->inner);
        if (__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE) != 0) {
            while (__atomic_load_n(&h->owner_in, __ATOMIC_ACQUIRE) != 0) sched_yield();
            lfh_queue_dead_locked(h, dead);
            dead = NULL;
        }
        pthread_mutex_unlock(&h->inner);
        {
            tt::NoStop ns;
            noser_undo.end();
            __atomic_fetch_sub(&g_heap_noser_active, 1u, __ATOMIC_ACQ_REL);
        }
    }
    return dead;
}

/* k slots of the slab are free again (c->lock held); appends a slab that is empty now onto *dead_out. */
static inline void lfh_unuse_locked(lfh_class *c, lfh_slab *s, uint32_t k, lfh_slab **dead_out)
{
    uint32_t prev_used = s->used;
    s->used -= k;
    if (s->used == 0) {
        if (s->in_avail) lfh_avail_remove(c, s);
        if (!c->empty_spare) {
            c->empty_spare = s;
        } else {
            s->next_avail = *dead_out;
            *dead_out = s;
        }
    } else if (prev_used == s->capacity) {
        lfh_avail_push(c, s);
    }
}
static inline void lfh_return_slot_locked(lfh_class *c, void *p, lfh_slab **dead_out)
{
    lfh_slab *s = lfh_slab_of(p);
    uint32_t i = lfh_slot_idx(s, p);
    s->free_map[i / LFH_MAP_BITS] |= (size_t)1 << (i % LFH_MAP_BITS);
    lfh_unuse_locked(c, s, 1, dead_out);
}
/* all slots of a magazine back to their slabs, a few at a time. Their slabs' counters are fetched before the lock is taken: each
 * is a cache miss when other threads free blocks of the slab, too, and all who want the lock waited for it */
static void lfh_return_mag(lfh_class *c, lfh_mag *m, lfh_slab **dead_out)
{
    while (m->n) {
        for (uint32_t i = m->n > 32 ? m->n - 32 : 0; i < m->n; i++) __builtin_prefetch(&lfh_slab_of(m->slot[i])->bump, 1);
        pthread_mutex_lock(&c->lock);
        c->nlocks++;
        for (int i = 0; i < 32 && m->n; i++) lfh_return_slot_locked(c, m->slot[--m->n], dead_out);
        pthread_mutex_unlock(&c->lock);
    }
}
/* a run of never-used slots, untouched */
static void lfh_return_run_locked(lfh_class *c, uint8_t *lo, uint8_t *hi, lfh_slab **dead_out)
{
    if (lo == hi) return;
    lfh_slab *s = lfh_slab_of(lo);
    if (__builtin_expect(!tt_touch_write_byte(&s->bump), 0)) return;
    uint32_t a = lfh_slot_idx(s, lo), b = lfh_slot_idx(s, hi);
    if (s->bump == b) __atomic_store_n(&s->bump, a, __ATOMIC_RELEASE);
    else for (uint32_t i = a; i < b; i++) {
        s->free_map[i / LFH_MAP_BITS] |= (size_t)1 << (i % LFH_MAP_BITS);
        if (s->dirty) (void)tt_poke((size_t *)lfh_slot_user(s, i) - 1, (size_t)0);   /* (as every free slot below bump: lfh_check) */
    }
    lfh_unuse_locked(c, s, b - a, dead_out);
}
/* up to max of the slab's free slots into out, the lowest address last (a magazine is taken from the end). The program can
 * write to the list by mistake: what it cleared there is lost, and what it set is sorted out by lfh_drop_live */
static uint32_t lfh_take_free_locked(lfh_slab *s, void **out, uint32_t max)
{
    uint32_t k = s->bump - s->used, left;
    if (k > max) k = max;
    left = k;
    for (uint32_t w = 0; left && w < LFH_MAP_WORDS; w++) {
        size_t m = s->free_map[w];
        for (; m && left; m &= m - 1) {
            uint32_t i = w * LFH_MAP_BITS + (uint32_t)__builtin_ctzl(m);
            if (__builtin_expect(i < s->bump, 1)) out[--left] = lfh_slot_user(s, i);
        }
        s->free_map[w] = m;
    }
    s->used += k;
    if (__builtin_expect(left != 0, 0)) memmove(out, out + left, (k - left) * sizeof *out);
    return k - left;
}
/* the slots taken that hold no live block (not under the lock: each is a cache miss, which the program would have next) */
static inline uint32_t lfh_drop_live(void **slot, uint32_t n)
{
    uint32_t k = 0;
    for (uint32_t i = 0; i < n; i++) if (__builtin_expect(peek_is((const size_t *)slot[i] - 1, (size_t)0), 1)) slot[k++] = slot[i];
    return k;
}
/* What the cache holds back to its slabs: all of it, or (slots false) only the runs nobody has used. compact: h->lock
 * is held, and lfh_retire_slabs_ctx */
static lfh_slab *lfh_tc_flush(xheap *h, lfh_tcache *tc, bool slots, bool compact)
{
    lfh_slab *dead = NULL;
    for (uint64_t left = tc->used; left; left &= left - 1) {   /* (few of the 64 in most threads) */
        const unsigned ci = (unsigned)__builtin_ctzll(left);
        lfh_class *c = &h->lfh->cls[ci];
        if (tc->fresh[ci] != tc->fresh_end[ci]) {
            pthread_mutex_lock(&c->lock);
            c->nlocks++;
            lfh_return_run_locked(c, tc->fresh[ci], tc->fresh_end[ci], &dead);
            pthread_mutex_unlock(&c->lock);
            tc->fresh[ci] = tc->fresh_end[ci] = NULL;
        }
        if (slots) {
            lfh_mag *m = lfh_tc_mag(tc, ci);
            lfh_return_mag(c, m, &dead);
            lfh_tc_use(tc, ci, m);
            lfh_return_mag(c, tc->spare[ci], &dead);
        }
    }
    return dead ? lfh_retire_slabs_ctx(h, dead, compact, compact) : NULL;
}
/* a magazine out of a class's depot (c->lock held); NULL: none */
static inline lfh_mag *lfh_depot_pop_locked(lfh_state *lfh, lfh_class *c)
{
    lfh_mag *m = c->depot;
    if (!m) return NULL;
    __atomic_store_n(&c->depot, m->next, __ATOMIC_RELAXED);
    c->depot_slabs -= m->slabs;
    __atomic_fetch_sub(&lfh->depot_slabs, m->slabs, __ATOMIC_RELAXED);
    return m;
}
static lfh_mag *lfh_depot_pop(lfh_state *lfh, lfh_class *c)
{
    if (!__atomic_load_n(&c->depot, __ATOMIC_RELAXED)) return NULL;
    pthread_mutex_lock(&c->lock);
    c->nlocks++;
    lfh_mag *m = lfh_depot_pop_locked(lfh, c);
    pthread_mutex_unlock(&c->lock);
    return m;
}
static bool lfh_depot_push(lfh_state *lfh, lfh_class *c, lfh_mag *m)
{
    pthread_mutex_lock(&c->lock);
    c->nlocks++;
    bool ok = c->depot_slabs + m->slabs <= LFH_DEPOT_CLASS && __atomic_load_n(&lfh->depot_slabs, __ATOMIC_RELAXED) + m->slabs <= LFH_DEPOT_ALL;
    if (ok) {
        m->next = c->depot;
        __atomic_store_n(&c->depot, m, __ATOMIC_RELAXED);
        c->depot_slabs += m->slabs;
        __atomic_fetch_add(&lfh->depot_slabs, m->slabs, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&c->lock);
    return ok;
}
/* Every 4 slow-path calls, inspect one other class in turn: gradually return magazines of a
 * size this thread no longer uses (spare first, then mag) and pop one idle depot magazine
 * without dirtying shared lfh_class cache lines when the depot is empty. */
static void lfh_trim(xheap *h, lfh_tcache *tc, unsigned but)
{
    if (++tc->trim_tick & 3u) return;
    unsigned ci = tc->trim_at++ % LFH_NCLASSES;
    if (ci == but) return;
    lfh_class *c = &h->lfh->cls[ci];
    lfh_mag *m = lfh_tc_mag(tc, ci), *sp = tc->spare[ci];
    lfh_slab *dead = NULL;
    uint32_t total = m->n + sp->n;
    if (total && total == tc->trim_n[ci]) {
        if (sp->n) {
            lfh_return_mag(c, sp, &dead);
        } else {
            lfh_return_mag(c, m, &dead);
            lfh_tc_use(tc, ci, m);
            if (tc->want[ci] > lfh_mag_min(ci)) lfh_tc_want(tc, ci, lfh_mag_min(ci));
        }
    }
    tc->trim_n[ci] = (uint16_t)(m->n + sp->n);
    if (__atomic_load_n(&c->depot, __ATOMIC_RELAXED)) {
        uint32_t nl = __atomic_load_n(&c->nlocks, __ATOMIC_RELAXED);
        if (nl == tc->trim_locks[ci]) {
            if (lfh_mag *d = lfh_depot_pop(h->lfh, c)) { lfh_return_mag(c, d, &dead); lfh_mag_free(d); }
            nl = __atomic_load_n(&c->nlocks, __ATOMIC_RELAXED);
        }
        tc->trim_locks[ci] = nl;
    }
    if (dead) lfh_free_slabs(lfh_retire_slabs_ctx(h, dead, false, false));
}
static void lfh_depot_drop(lfh_state *lfh, lfh_class *c, lfh_slab **dead_out)
{
    while (lfh_mag *m = lfh_depot_pop(lfh, c)) { lfh_return_mag(c, m, dead_out); lfh_mag_free(m); }
}
/* HeapUnlock, still under h->lock: the slabs that emptied meanwhile (lfh_retire_slabs_ctx) into h->dead_lfh_slabs */
static __attribute__((noinline, cold)) void lfh_drop_empty(xheap *h)
{
    lfh_slab *dead = NULL;
    for (lfh_class &c : h->lfh->cls) {
        lfh_depot_drop(h->lfh, &c, &dead);
        pthread_mutex_lock(&c.lock);
        for (lfh_slab *s = c.avail_head, *next; s; s = next) {
            next = s->next_avail;
            if (s->used) continue;
            lfh_avail_remove(&c, s);
            if (!c.empty_spare) c.empty_spare = s;
            else { s->next_avail = dead; dead = s; }
        }
        pthread_mutex_unlock(&c.lock);
    }
    if (dead) lfh_retire_slabs_ctx(h, dead, true, false);
}

static lfh_state *lfh_state_create(void)
{
    size_t lfh_sz = (sizeof(lfh_state) + 4095u) & ~(size_t)4095u;
    lfh_state *lfh = (lfh_state *)mmap(NULL, lfh_sz,
                                       PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (lfh == MAP_FAILED) return NULL;
    tt_vm_hide_range(lfh, lfh_sz);
    pthread_mutex_init(&lfh->slabs_lock, NULL);
    for (unsigned ci = 0; ci < LFH_NCLASSES; ci++) {
        pthread_mutex_init(&lfh->cls[ci].lock, NULL);
        uint32_t cap = lfh_class_cap(ci);
        uint32_t stride = (uint32_t)LFH_SLOT_HDR + cap;
        lfh->cls[ci].cap = cap;
        lfh->cls[ci].stride = stride;
        lfh->cls[ci].capacity = (uint32_t)((LFH_SLAB_SIZE - LFH_SLAB_HDR) / stride);
    }
    return lfh;
}

/* a word other threads set, tested in one instruction (GCC loads an atomic one into a register first) */
template <class T> static TT_AI bool word_set(const T *p)
{
#ifdef __SANITIZE_THREAD__
    return __atomic_load_n(p, __ATOMIC_ACQUIRE) != 0;
#else
    __asm__ goto("cmp%z0 $0, %0\n\tjne %l[set]" : : "m"(*p) : "cc", "memory" : set);
    return false;
set:
    return true;
#endif
}
static TT_AI void lfh_mark(void *p, size_t n)
{
    ((size_t *)p)[-2] = n;
    __atomic_store_n(&((size_t *)p)[-1], heap_magic(p), __ATOMIC_RELEASE);
}
static TT_AI void lfh_zero_small(void *p, size_t n)   /* (a slot is a multiple of 16 bytes) */
{
    for (size_t *w = (size_t *)p, *end = (size_t *)((uint8_t *)p + n); w < end; w += 16 / sizeof *w) {
        w[0] = w[1] = 0;
        if (!TT_64) w[2] = w[3] = 0;
        __asm__("" : "+r"(w));   /* (not made a call of memset, which needs a stack frame and the XMM registers saved) */
    }
}
static TT_AI void *lfh_hand_out(void *p, size_t n, bool zero)
{
    lfh_mark(p, n);
    if (__builtin_expect(zero, 0)) {
        if (n <= 256) lfh_zero_small(p, n);
        else ms_heap_zero(p, (n + sizeof(void *) - 1) & ~(sizeof(void *) - 1));
    }
    return p;
}
/* The class's lock is needed. tc: the thread's cache, all empty for this class; NULL: it has none, or a HeapLock is held */
static WINAPI __attribute__((noinline, cold)) void *lfh_alloc_refill(lfh_tcache *tc, xheap *h, unsigned ci, size_t n, bool zero)
{
    lfh_state *lfh = h->lfh;
    lfh_class *c = &lfh->cls[ci];
    int heap_locked = 0;   /* xh_held */
    uint32_t want = 1, room = 1, got = 0, run = 0;   /* room: in slots */
    void *one = NULL, **slots = &one;
    bool own = false;   /* the depot's magazines are too large for what the thread may have */
    if (!tc && h->is_process && !lfh_tc_p) tc = lfh_tc_init();
    if (tc) lfh_tc_grow(tc, ci);
magazine:
    if (tc) {
        want = tc->want[ci];
        uint32_t mc = lfh_tc_magcap(tc, ci);
        if (want > 1 && tc->mag[ci]->room != mc && (own || !(want >= lfh_mag_min(ci) && __atomic_load_n(&c->depot, __ATOMIC_RELAXED))))
            if (lfh_mag *m = lfh_mag_new(mc, ci)) { lfh_mag_free(tc->mag[ci]); lfh_tc_use(tc, ci, m); }
        if (want > 1 && tc->mag[ci]->room >= want) { room = want; slots = tc->mag[ci]->slot; }
    }
retry:
    if (h->is_process && __builtin_expect(__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE) != 0, 0) && !heap_locked) {
        heap_locked = xh_enter(h);
        tc = NULL; want = room = 1; slots = &one;
    }
    pthread_mutex_lock(&c->lock);
    if (h->is_process && __builtin_expect(!heap_locked && __atomic_load_n(&h->owner, __ATOMIC_RELAXED) != 0, 0)) {
        pthread_mutex_unlock(&c->lock);
        goto retry;
    }
    c->nlocks++;
    if (lfh_mag *m = want > 1 && c->depot && want >= lfh_mag_min(ci) && (c->depot->room <= want || lfh_tc_want(tc, ci, c->depot->room)) ? lfh_depot_pop_locked(lfh, c) : NULL) {
        pthread_mutex_unlock(&c->lock);
        lfh_mag_free(tc->mag[ci]);
        m->cap = lfh_mag_min(ci);
        void *p = m->slot[--m->n];
        lfh_tc_use(tc, ci, m);
        return lfh_hand_out(p, n, zero);
    }
    if (want > room && !own) {   /* (bug: no magazine was made because the depot has some, and each block took the lock) */
        pthread_mutex_unlock(&c->lock);
        own = true;
        goto magazine;
    }
    if (!c->avail_head && c->empty_spare) {
        lfh_avail_push(c, c->empty_spare);
        c->empty_spare = NULL;
    }
    uint32_t look = room < 8 ? 2 : room < 64 ? room / 4 : 16;   /* not at every slab when each has little: lfh_mag_scattered, and the lock is held */
    for (lfh_slab *s = c->avail_head, *next; s && got < room && look; s = next, look--) {
        next = s->next_avail;
        got += lfh_take_free_locked(s, slots + got, room - got);
        if (s->used == s->capacity) lfh_avail_remove(c, s);
    }
    lfh_mag *spent = NULL;
    uint32_t taken = 0;
    if (lfh_mag *m = got ? NULL : c->depot) {   /* some of a magazine's, which stays there (bug: threads with a block or two took never-used slots instead) */
        taken = m->n < room ? m->n : room;
        memcpy(slots, m->slot + (m->n -= taken), taken * sizeof *slots);
        if (!m->n) spent = lfh_depot_pop_locked(lfh, c);
    }
    void *p = NULL;
    bool clean = false;    /* still as the kernel gave it: zero */
    if (lfh_slab *s = got || taken ? NULL : c->avail_head; s && s->bump < s->capacity) {   /* nothing free, so it has never-used ones (none: the program wrote to its list): they are handed out untouched (XIGNCODE3 reads new blocks) */
        run = s->capacity - s->bump < want ? s->capacity - s->bump : want;
        p = lfh_slot_user(s, s->bump);
        __atomic_store_n(&s->bump, s->bump + run, __ATOMIC_RELEASE); s->used += run;
        clean = !s->dirty;
        if (s->used == s->capacity) lfh_avail_remove(c, s);
    }
    pthread_mutex_unlock(&c->lock);
    free(spent);
    lfh_mag *hold = NULL;
    if (!taken && got) {
        if (slots != &one) { hold = tc->mag[ci]; lfh_tc_use(tc, ci, &lfh_mag_none); }
        got = lfh_drop_live(slots, got);
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
    } else if (taken) {
        got = taken;
    }
    if (got) p = slots[got - 1];
    if (p) {
        if (hold) {
            bool same_tc = tc == (h->is_process ? lfh_tc_p : lfh_tc_have(h));
            hold->n = got - 1;
            if (__builtin_expect(same_tc && tc->mag[ci] == &lfh_mag_none, 1)) {
                lfh_tc_use(tc, ci, hold);
            } else {
                lfh_slab *dead = NULL;
                lfh_return_mag(c, hold, &dead);
                lfh_mag_free(hold);
                if (dead) lfh_free_slabs(lfh_retire_slabs_ctx(h, dead, heap_locked, false));
                if (!same_tc) tc = NULL;
            }
        } else if (got) { if (slots != &one) tc->top[ci] = slots + got - 1; }
        else if (run > 1) { tc->fresh[ci] = (uint8_t *)p + c->stride; tc->fresh_end[ci] = (uint8_t *)p + (size_t)run * c->stride; }
        if (heap_locked) xh_leave(h, (xh_held)heap_locked);
        if (tc) lfh_trim(h, tc, ci);
        return lfh_hand_out(p, n, zero && !clean);
    }
    if (hold) {
        bool same_tc = tc == (h->is_process ? lfh_tc_p : lfh_tc_have(h));
        if (same_tc && tc->mag[ci] == &lfh_mag_none) { hold->n = 0; lfh_tc_use(tc, ci, hold); }
        else lfh_mag_free(hold);
        if (!same_tc) tc = NULL;
        if (!same_tc || tc->fresh[ci] != tc->fresh_end[ci]) want = 1;
    }

    /* An empty slab from the reserve, else a fresh 64 KiB OS-zeroed one (outside slabs_lock and cls->lock). */
    const DWORD prot = xh_prot(h->flags);
    const bool exec = prot != xh_prot(0);
    lfh_slab *ns = exec ? NULL : lfh_reserve_take(0);
    const bool dirty = ns && ns->gen == h->gen;
    if (ns && !dirty) heap_zero(ns, LFH_SLAB_SIZE);   /* another heap's: as from the system (bug: a new heap's first blocks were not zero) */
    if (!ns) ns = (lfh_slab *)xh_map(LFH_SLAB_SIZE, MEM_RESERVE | MEM_COMMIT, prot, h->is_process);
    if (!ns) {
        if (heap_locked) xh_leave(h, (xh_held)heap_locked);
        return NULL;
    }
    ns->heap = h;
    ns->gen = h->gen;
    ns->cls = ci;
    ns->cap = c->cap;
    ns->stride = c->stride;
    ns->capacity = c->capacity;
    ns->bump = ns->used = run = c->capacity < want ? c->capacity : want;
    ns->in_avail = false;
    ns->dirty = dirty;
    ns->exec = exec;
    if (dirty) memset(ns->free_map, 0, sizeof ns->free_map);
    p = lfh_slot_user(ns, 0);
    lfh_hand_out(p, n, zero && dirty);   /* brand-new slot; populate header before publishing slab */
    __atomic_store_n(&ns->sig, lfh_slab_sig(ns), __ATOMIC_RELEASE);

    pthread_mutex_lock(&lfh->slabs_lock);
    ns->prev_all = lfh->slabs_tail;
    ns->next_all = NULL;
    if (lfh->slabs_tail) lfh->slabs_tail->next_all = ns; else lfh->slabs_head = ns;
    lfh->slabs_tail = ns;
    lfh_slab_set_insert(lfh, ns);
    pthread_mutex_unlock(&lfh->slabs_lock);

    if (run > 1) { tc->fresh[ci] = (uint8_t *)p + c->stride; tc->fresh_end[ci] = (uint8_t *)p + (size_t)run * c->stride; }
    pthread_mutex_lock(&c->lock);
    c->nlocks++;
    if (c->capacity > run) lfh_avail_push(c, ns);
    pthread_mutex_unlock(&c->lock);
    if (heap_locked) xh_leave(h, (xh_held)heap_locked);
    return p;
}
/* one block of a private heap the thread has no cache for: with many heaps in turn that is every call */
static WINAPI __attribute__((noinline)) void *lfh_alloc_one(xheap *h, unsigned ci, size_t n, bool zero)
{
    lfh_class *c = &h->lfh->cls[ci];
    void *p = NULL;
    pthread_mutex_lock(&c->lock);
    if (!c->avail_head && c->empty_spare) {
        lfh_avail_push(c, c->empty_spare);
        c->empty_spare = NULL;
    }
    if (lfh_slab *s = c->avail_head; s && s->used < s->bump && lfh_take_free_locked(s, &p, 1)) {
        c->nlocks++;
        if (s->used == s->capacity) lfh_avail_remove(c, s);
    }
    pthread_mutex_unlock(&c->lock);
    return p && lfh_drop_live(&p, 1) ? lfh_hand_out(p, n, zero) : lfh_alloc_refill(NULL, h, ci, n, zero);
}
/* the magazine in use is empty: the second one, then the run of never-used slots, without a lock */
static TT_AI void *lfh_alloc_slow_here(lfh_tcache *tc, xheap *h, unsigned ci, size_t n, bool zero)
{
    if (tc) {
        lfh_mag *m = tc->spare[ci];
        if (__builtin_expect(m->n != 0, 0)) {
            lfh_mag *e = lfh_tc_mag(tc, ci);
            if (e->cap > 16) e->cap = lfh_mag_min(ci);   /* what is freed next may be from anywhere */
            void *p = m->slot[--m->n];
            tc->spare[ci] = e;
            lfh_tc_use(tc, ci, m);
            return lfh_hand_out(p, n, zero);
        }
        uint8_t *p = tc->fresh[ci];
        if (__builtin_expect(p != tc->fresh_end[ci], 1)) {
            tc->fresh[ci] = p + lfh_recip_tbl.e[ci].stride;
            return lfh_hand_out(p, n, zero && lfh_slab_of(p)->dirty);
        }
        lfh_mag *e = lfh_tc_mag(tc, ci);
        if (e->cap > 16) { e->cap = lfh_mag_min(ci); lfh_tc_use(tc, ci, e); }
    }
    return lfh_alloc_refill(tc, h, ci, n, zero);
}
static WINAPI TT_NOSP __attribute__((noinline)) void *lfh_alloc_slow(lfh_tcache *tc, xheap *h, unsigned ci, size_t n, bool zero) { return lfh_alloc_slow_here(tc, h, ci, n, zero); }

/* the block's magic word goes: one of two frees of it gets that. What the program wrote over it since the caller saw it stays */
static TT_AI bool lfh_claim(void *p)
{
    size_t w = heap_magic(p);
    return __builtin_expect(__atomic_compare_exchange_n(&((size_t *)p)[-1], &w, (size_t)0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED), 1);
}
/* a slot from the magazine in use (NULL: it is empty), and a freed block into it (false: it is full, or the block is no live one) */
static TT_AI void *lfh_tc_pop(lfh_tcache *tc, unsigned ci)
{
    void **t = tc->top[ci] - 1, *p = *t;
    if (__builtin_expect(p != NULL, 1)) tc->top[ci] = t;
    return p;
}
static TT_AI bool lfh_tc_push_claimed(lfh_tcache *tc, unsigned ci, void *p)
{
    void **t = tc->top[ci];
    if (__builtin_expect(t >= tc->end[ci], 0)) return false;
    *t = p;
    tc->top[ci] = t + 1;
    return true;
}
static TT_AI void *lfh_alloc_from(lfh_tcache *tc, xheap *h, unsigned ci, size_t n, bool zero)
{
    if (__builtin_expect(tc != NULL, 1))
        if (void *p = lfh_tc_pop(tc, ci)) return lfh_hand_out(p, n, zero);
    return lfh_alloc_slow(tc, h, ci, n, zero);
}
/* (another thread's HeapLock does not hold a private heap's slots, as on Windows: wave_1330) */
static TT_AI void *lfh_alloc_private_here(xheap *h, size_t n, bool zero)
{
    const unsigned ci = lfh_class_of(n);
    lfh_tcache *tc = lfh_tc_private(h);
    return __builtin_expect(tc != NULL, 1) ? lfh_alloc_from(tc, h, ci, n, zero) : lfh_alloc_one(h, ci, n, zero);
}
static WINAPI __attribute__((noinline)) void *lfh_alloc_private(xheap *h, size_t n, bool zero) { return lfh_alloc_private_here(h, n, zero); }
/* ph: the process heap */
static TT_AI void *lfh_alloc_process(xheap *ph, size_t n, bool zero)
{
    const unsigned ci = lfh_class_of(n);   /* (before the cache is loaded: i386 has no register to keep both) */
    return lfh_alloc_from(__builtin_expect(!__atomic_load_n(&ph->owner, __ATOMIC_ACQUIRE), 1) ? lfh_tc_p : NULL, ph, ci, n, zero);
}
/* The usual calls: a small block of the process heap out of this thread's magazine and into it, nothing else. They call no function,
 * so that HeapAlloc and HeapFree need no stack frame. NULL, false: nothing is done yet, the full way it is (*empty: the size
 * class + 1 when only the magazine was empty) */
static TT_AI void *lfh_alloc_quick(const xheap *ph, size_t n, bool zero, unsigned *empty = nullptr)
{
    if (__builtin_expect(n > 256, 0) && (zero || tt_proton_heap_zero || n > LFH_MAX_SIZE)) return NULL;
    const unsigned ci = lfh_class_of(n);
    lfh_tcache *tc = lfh_tc_p;   /* (there is one: so there is a process heap) */
    if (__builtin_expect(!tc || word_set(&ph->owner), 0)) return NULL;
    void *p = lfh_tc_pop(tc, ci);
    if (__builtin_expect(!p, 0)) {
        if (empty) *empty = ci + 1;
        return NULL;
    }
    lfh_mark(p, n);
    if (__builtin_expect(zero || tt_proton_heap_zero, 0)) lfh_zero_small(p, n);
    return p;
}
/* the same block when lfh_alloc_quick found nothing: mostly the magazine is empty, as always in a heap that only grows. NULL: the
 * full way it is */
static TT_AI void *lfh_alloc_next(xheap *ph, size_t n, bool zero)
{
    const unsigned ci = lfh_class_of(n);
    lfh_tcache *tc = lfh_tc_p;
    if (__builtin_expect(!tc || word_set(&ph->owner), 0)) return NULL;
    if (void *p = lfh_tc_pop(tc, ci)) return lfh_hand_out(p, n, zero);
    return lfh_alloc_slow_here(tc, ph, ci, n, zero);
}
static constexpr unsigned HEAP_UI_BLOOM_WORD_BITS = (unsigned)(sizeof(uintptr_t) * 8u);
static constexpr size_t HEAP_UI_BLOOM_INIT_BITS = 65536u;
struct heap_ui_bloom_tab {
    uintptr_t mask;               /* power-of-2 bit count minus 1 */
    heap_ui_bloom_tab *prev;      /* retired smaller snapshots (geometric sum < live) */
    uintptr_t words[];
};
alignas(64) static size_t g_heap_user_info_count = 0;
alignas(64) static heap_ui_bloom_tab *g_heap_ui_bloom_tab = nullptr;
static uint32_t *g_heap_ui_bloom_counts = nullptr;   /* guarded by g_heap_meta_lock */
static size_t g_heap_ui_bloom_bits = 0;              /* guarded by g_heap_meta_lock */
static TT_AI uintptr_t heap_user_info_hash1(const void *p)
{
#if TT_64
    uint64_t x = (uint64_t)(uintptr_t)p >> 4;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    return (uintptr_t)(x ^ (x >> 27));
#else
    uint32_t x = (uint32_t)(uintptr_t)p >> 3;
    x ^= x >> 16;
    x *= 0x7feb352du;
    return (uintptr_t)(x ^ (x >> 15));
#endif
}
static TT_AI uintptr_t heap_user_info_hash2(const void *p)
{
#if TT_64
    uint64_t x = (uint64_t)(uintptr_t)p >> 4;
    x ^= x >> 33;
    x *= 0x94d049bb133111ebull;
    return (uintptr_t)(x ^ (x >> 31));
#else
    uint32_t x = (uint32_t)(uintptr_t)p >> 3;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    return (uintptr_t)(x ^ (x >> 16));
#endif
}
static TT_AI bool heap_user_info_maybe(const void *p)
{
    if (__builtin_expect(!__atomic_load_n(&g_heap_user_info_count, __ATOMIC_ACQUIRE), 1)) return false;
    const heap_ui_bloom_tab *t = __atomic_load_n(&g_heap_ui_bloom_tab, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) return true;
    uintptr_t mask = t->mask;
    uintptr_t h1 = heap_user_info_hash1(p) & mask;
    uintptr_t w1 = __atomic_load_n(&t->words[h1 / HEAP_UI_BLOOM_WORD_BITS], __ATOMIC_ACQUIRE);
    if (!(w1 & ((uintptr_t)1u << (h1 & (HEAP_UI_BLOOM_WORD_BITS - 1u))))) return false;
    uintptr_t h2 = heap_user_info_hash2(p) & mask;
    uintptr_t w2 = __atomic_load_n(&t->words[h2 / HEAP_UI_BLOOM_WORD_BITS], __ATOMIC_ACQUIRE);
    return (w2 & ((uintptr_t)1u << (h2 & (HEAP_UI_BLOOM_WORD_BITS - 1u)))) != 0;
}
static inline void *lfh_alloc_raw(xheap *h, size_t n, bool zero) { return h->is_process ? lfh_alloc_process(h, n, zero) : lfh_alloc_private(h, n, zero); }

/* The magazine in use is full, or (claimed false) a HeapLock is held: the block is still live, and goes to its slab */
static __attribute__((noinline)) DWORD lfh_free_slow_sysv(lfh_tcache *tc, xheap *h, void *p, unsigned ci, bool claimed)
{
    lfh_state *lfh = h->lfh;
    lfh_class *c = &lfh->cls[ci];
    int heap_locked = 0;   /* xh_held */
    lfh_slab *dead = NULL;
    if (claimed && tc) {
        lfh_mag *m = lfh_tc_mag(tc, ci), *e = tc->spare[ci];
        const uint32_t room = m->room, scatter_min = ci < 32u ? 16u : 4u;
        if (m->n && (m->n >= scatter_min || m->n != m->cap || m->n >= room) && lfh_mag_scattered(m)) {
            lfh_return_mag(c, m, &dead);
            m->cap = room < scatter_min ? room : scatter_min;
        } else if (m->n && m->n == m->cap && m->n < room) {
            m->cap = 2 * m->n < room ? 2 * m->n : room;
            m->slot[m->n++] = p;
            lfh_tc_use(tc, ci, m);
            return 0;
        } else {   /* it is full (or as a lock filled it), or none: the second one is next */
            if (e->n) {
                tc->spare[ci] = &lfh_mag_none;
                lfh_tc_grow(tc, ci);
                if (lfh_depot_push(lfh, c, e)) e = &lfh_mag_none;
                else lfh_return_mag(c, e, &dead);
            } else if (!tc->want[ci]) lfh_tc_grow(tc, ci);
            if (uint32_t r = lfh_tc_magcap(tc, ci); e->room != r)
                if (lfh_mag *b = lfh_mag_new(r, ci)) { lfh_mag_free(e); e = b; }
            if (e->room) e->cap = lfh_mag_min(ci);
            tc->spare[ci] = m;
            m = e;
        }
        if (m->room) { m->slot[m->n++] = p; p = NULL; }
        lfh_tc_use(tc, ci, m);
        lfh_trim(h, tc, ci);
        if (dead) lfh_free_slabs(lfh_retire_slabs_ctx(h, dead, false, false));
        if (!p) return 0;
        dead = NULL;
    }
retry:
    if (h->is_process && __builtin_expect(__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE) != 0, 0) && !heap_locked)
        heap_locked = xh_enter(h);
    pthread_mutex_lock(&c->lock);
    if (h->is_process && __builtin_expect(!heap_locked && __atomic_load_n(&h->owner, __ATOMIC_RELAXED) != 0, 0)) {
        pthread_mutex_unlock(&c->lock);
        goto retry;
    }
    c->nlocks++;
    if (!claimed) {
        lfh_slab *rs = lfh_slab_of(p);
        size_t rsw = 0;
        if (__builtin_expect(!peek_inline(&rs->sig, &rsw) || rsw != lfh_slab_sig(rs)
                             || rs->heap != h || rs->cls != ci
                             || rs->stride != c->stride || rs->capacity != c->capacity, 0)) {
            pthread_mutex_unlock(&c->lock);
            if (heap_locked) xh_leave(h, (xh_held)heap_locked);
            return ERROR_INVALID_PARAMETER;
        }
        size_t w = heap_magic(p);
        int cr = xh_try_cas(&((size_t *)p)[-1], &w, (size_t)0);
        if (__builtin_expect(cr <= 0, 0)) {
            pthread_mutex_unlock(&c->lock);
            if (heap_locked) xh_leave(h, (xh_held)heap_locked);
            if (cr < 0) {
                tt_raise_guest_fault(true);
                heap_locked = 0;
                goto retry;
            }
            return ERROR_INVALID_PARAMETER;
        }
    }
    lfh_return_slot_locked(c, p, &dead);
    pthread_mutex_unlock(&c->lock);
    if (__builtin_expect(dead != NULL, 0)) lfh_free_slabs(lfh_retire_slabs_ctx(h, dead, heap_locked, false));
    if (heap_locked) xh_leave(h, (xh_held)heap_locked);
    if (!h->is_process) {
        if (xh_tcache *t = xtc_p; t && t->total && ++t->misses >= 64) xtc_flush(t);
    }
    return 0;
}

static WINAPI __attribute__((noinline)) DWORD lfh_free_slow_ms(lfh_tcache *tc, xheap *h, void *p, unsigned ci, bool claimed)
{
    return lfh_free_slow_sysv(tc, h, p, ci, claimed);
}

template <bool ms_slow = false>
static TT_AI DWORD lfh_free_to(xheap *h, void *p, unsigned ci, bool is_process)
{
    if (__builtin_expect(!lfh_claim(p), 0)) return ERROR_INVALID_PARAMETER;
    __atomic_signal_fence(__ATOMIC_ACQ_REL);
    lfh_tcache *tc = is_process ? (lfh_tc_p ? lfh_tc_p : lfh_tc_init()) : lfh_tc_private(h);
    if (__builtin_expect(tc && lfh_tc_push_claimed(tc, ci, p), 1)) return 0;
    return ms_slow ? lfh_free_slow_ms(tc, h, p, ci, true) : lfh_free_slow_sysv(tc, h, p, ci, true);
}
static WINAPI __attribute__((noinline)) DWORD lfh_free_private(xheap *h, void *p, unsigned ci) { return lfh_free_to<true>(h, p, ci, false); }
template <bool ms_slow = false>
static TT_AI DWORD lfh_free(void *p, lfh_slab *s)
{
    xheap *h = s->heap;
    unsigned ci = s->cls;
    if (__builtin_expect(!h->is_process, 0)) return lfh_free_private(h, p, ci);
    if (__builtin_expect(!__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE), 1))
        return lfh_free_to<ms_slow>(h, p, ci, true);
    return ms_slow ? lfh_free_slow_ms(NULL, h, p, ci, false) : lfh_free_slow_sysv(NULL, h, p, ci, false);
}

static bool lfh_check(xheap *h)
{
    lfh_state *lfh = __atomic_load_n(&h->lfh, __ATOMIC_ACQUIRE);
    if (!lfh) return true;
    bool ok = true;
    pthread_mutex_lock(&lfh->slabs_lock);
    for (lfh_slab *s = lfh->slabs_head; s && ok; s = s->next_all) {
        size_t sw = 0;
        if (!peek_inline(&s->sig, &sw) || sw != lfh_slab_sig(s) || s->heap != h || s->cls >= LFH_NCLASSES) {
            ok = false;
            break;
        }
        lfh_class *c = &lfh->cls[s->cls];
        pthread_mutex_lock(&c->lock);
        if (s->bump > s->capacity || s->used > s->bump) {
            ok = false;
            pthread_mutex_unlock(&c->lock);
            break;
        }
        uint32_t seen = 0;
        for (uint32_t w = 0; w < LFH_MAP_WORDS; w++)
            for (size_t m = s->free_map[w]; m && ok; m &= m - 1, seen++) {
                uint32_t i = w * LFH_MAP_BITS + (uint32_t)__builtin_ctzl(m);
                size_t mw = 0;
                if (i >= s->bump || !peek_inline((const size_t *)lfh_slot_user(s, i) - 1, &mw) || mw != 0) ok = false;
            }
        if (seen != s->bump - s->used) ok = false;
        pthread_mutex_unlock(&c->lock);
    }
    pthread_mutex_unlock(&lfh->slabs_lock);
    return ok;
}

static inline void xheap_mark_lfh(xheap *x)
{
    __atomic_store_n(&x->lfh_on, true, __ATOMIC_RELAXED);
    if (!(__atomic_load_n(&x->hdr.ForceFlags, __ATOMIC_ACQUIRE) & HEAP_DEBUG_FLAGS_)) {
        __atomic_store_n(&x->hdr.FrontEndHeapType, (uint8_t)2, __ATOMIC_RELEASE);
        __atomic_store_n(&x->hdr.RequestedFrontEndHeapType, (uint8_t)2, __ATOMIC_RELEASE);
    }
}
static TT_AI void xheap_request_lfh(xheap *x)
{
    /* Win11 26100: HeapSetInformation(LFH) records RequestedFrontEndHeapType=2 and keeps
     * FrontEndHeapType=0 until allocations actually trigger LFH activation. */
    if (!(__atomic_load_n(&x->hdr.ForceFlags, __ATOMIC_ACQUIRE) & HEAP_DEBUG_FLAGS_))
        __atomic_store_n(&x->hdr.RequestedFrontEndHeapType, (uint8_t)2, __ATOMIC_RELEASE);
}
static void xheap_hdr_init(xheap *h, DWORD eff_flags, DWORD force_flags, bool lfh_active)
{
    nt_heap_hdr &hdr = h->hdr;
    hdr.SegmentSignature = 0xFFEEFFEEu;
    hdr.SegmentList.Flink = &hdr.SegmentListEntry;
    hdr.SegmentList.Blink = &hdr.SegmentListEntry;
    hdr.SegmentListEntry.Flink = &hdr.SegmentList;
    hdr.SegmentListEntry.Blink = &hdr.SegmentList;
    hdr.Heap = h;
    hdr.BaseAddress = h;
    hdr.NumberOfPages = (ULONG)(h->seg0.reserved / 0x1000u);
    hdr.FirstEntry = xh_first(&h->seg0, h);
    hdr.LastValidEntry = (uint8_t *)h + h->seg0.reserved;
    hdr.NumberOfUnCommittedPages = (ULONG)((h->seg0.reserved > h->seg0.size ? h->seg0.reserved - h->seg0.size : 0) / 0x1000u);
    hdr.UCRSegmentList.Flink = hdr.UCRSegmentList.Blink = &hdr.UCRSegmentList;
    hdr.Flags = eff_flags;
    hdr.ForceFlags = force_flags;
    hdr.EncodeFlagMask = 0x00100000u;
    uintptr_t cookie = (uintptr_t)xheap_sig(h);
    /* x64 _HEAP_ENTRY starts with PreviousBlockPrivateData (0 in Encoding), key in upper 8B; x86 has no prefix. */
    hdr.Encoding.w[0] = TT_64 ? (uintptr_t)0 : ((cookie ^ (uintptr_t)0xA55A5AA5u) | 1u);
    hdr.Encoding.w[1] = TT_64 ? ((cookie ^ (uintptr_t)0xA55A5AA55AA5A55Aull) | 1u) : ((cookie >> 1) | 1u);
    /* 508 KiB / HEAP_GRANULARITY: 0x7F00 (16B units on x64), 0xFE00 (8B units on x86). */
    hdr.VirtualMemoryThreshold = TT_64 ? 0x7F00u : 0xFE00u;
    hdr.Signature = 0xEEFFEEFFu;
    hdr.SegmentReserve = 0x00100000u;
    hdr.SegmentCommit = 0x00002000u;
    hdr.DeCommitFreeBlockThreshold = 0x00001000u;
    hdr.DeCommitTotalFreeThreshold = 0x00010000u;
    hdr.MaximumAllocationSize = h->fixed ? XFIXED_MAX : (TT_64 ? (SIZE_T)0x7FFFFFFFEFF0ull : (SIZE_T)0x7FFDEFFFul);
    hdr.ProcessHeapsListIndex = 0u;   /* Win11 26100 (24H2): stays 0 on ProcessHeap and private heaps */
    hdr.UCRList.Flink = hdr.UCRList.Blink = &hdr.UCRList;
    hdr.AlignRound = TT_64 ? 0x1Fu : 0x0Fu;
    hdr.AlignMask = ~(ULONG_PTR)(TT_64 ? 0xFu : 0x7u);
    hdr.VirtualAllocdBlocks.Flink = hdr.VirtualAllocdBlocks.Blink = &hdr.VirtualAllocdBlocks;
    hdr.FreeLists.Flink = hdr.FreeLists.Blink = &hdr.FreeLists;
    hdr.FrontEndHeapType = lfh_active ? 2u : 0u;
    hdr.RequestedFrontEndHeapType = hdr.FrontEndHeapType;
}

static xheap *xheap_create_internal(DWORD flags, SIZE_T initial, SIZE_T maximum, bool is_process,
                                    void *ext_base = nullptr, xheap::commit_routine_t commit_fn = nullptr)
{
    if (maximum && maximum < initial) maximum = initial;   /* as Windows (RtlCreateHeap) */
    if (is_process || (!maximum && !ext_base)) flags |= HEAP_GROWABLE_;
    else if (maximum) flags &= ~HEAP_GROWABLE_;
    uint8_t *peb = tt_current_peb();
    uint32_t gflags = 0;
    bool dbg = peb && tt_peek_u32(peb + PEB_NtGlobalFlag, &gflags) && (gflags & 0x70u);
    DWORD dbg_flags = dbg ? HEAP_DEBUG_FLAGS_ : 0u;
    size_t first = maximum ? maximum : initial;
    if (first > tt_max_app_address() / 2) { if (!is_process) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    size_t area, sz, init_commit = 0;
    if (ext_base) {
        /* xheap_lookup/xheap_destroy/xh_chunk_heap require 64 KiB heap-base alignment; never link misaligned ext_base. */
        if ((uintptr_t)ext_base & 0xFFFFu) return NULL;
        init_commit = initial >= 0x1000 ? ((initial + 0xFFFu) & ~(size_t)0xFFFu) : 0x1000;
        sz = maximum >= init_commit ? ((maximum + 0xFFFu) & ~(size_t)0xFFFu) : init_commit;
        if (init_commit <= XHEAP_HDR + XFENCE + XMIN) return NULL;
        area = (init_commit - XHEAP_HDR - XFENCE) & ~(XALIGN - 1);
    } else if (maximum) {   /* a fixed heap: rounded to 0x2000 (x64) / 0x1000 (i386), matching Windows */
        const size_t fix_align = 0x400 * sizeof(void *);
        size_t m = (maximum + fix_align - 1) & ~(fix_align - 1);
        area = m > XHEAP_HDR + XFENCE + XMIN ? (m - XHEAP_HDR - XFENCE) & ~(XALIGN - 1) : XMIN;
        sz = (XHEAP_HDR + area + XFENCE + fix_align - 1) & ~(fix_align - 1);
        init_commit = sz;
    } else if (is_process) {   /* default process heap: at least 1 MiB */
        sz = (first + XHEAP_HDR + XFENCE + XMIN + 0xFFFF) & ~(size_t)0xFFFF;
        if (sz < XSEG_MIN) sz = XSEG_MIN;
        area = sz - XHEAP_HDR - XFENCE;
        init_commit = sz;
    } else {         /* private growable heap: 64 KiB granularity over initial commit (Windows RtlCreateHeap) */
        const size_t ic_align = 0x400 * sizeof(void *);
        size_t commit_sz = (first + ic_align - 1) & ~(ic_align - 1);
        sz = (commit_sz + 1 + 0xFFFF) & ~(size_t)0xFFFF;
        if (sz < 0x10000) sz = 0x10000;
        init_commit = commit_sz < ic_align ? ic_align : commit_sz;
        if (init_commit > sz) init_commit = sz;
        area = init_commit - XHEAP_HDR - XFENCE;
    }
    DWORD err = 0;
    xheap *h = NULL;
    if (ext_base) {
        if (commit_fn) {
            void *addr = ext_base;
            SIZE_T csz = init_commit;
            NTSTATUS cst;
            { tt::AppCall app; cst = commit_fn(ext_base, &addr, &csz); }
            if (cst < 0) return NULL;
        } else {
            DWORD cerr = 0;
            if (!tt_virtual_alloc(ext_base, init_commit, MEM_COMMIT, xh_prot(flags), &cerr)) return NULL;
        }
        h = (xheap *)ext_base;
        if (!tt_poke_zero(h, XHEAP_HDR)) return NULL;
    } else if (init_commit == sz) {
        h = (xheap *)xh_map(sz, MEM_RESERVE | MEM_COMMIT, xh_prot(flags));
    } else {
        h = (xheap *)xh_map(sz, MEM_RESERVE, xh_prot(flags));
        if (h && !tt_virtual_alloc(h, init_commit, MEM_COMMIT, xh_prot(flags), &err)) {
            tt_virtual_free(h, 0, MEM_RELEASE);
            h = NULL;
        }
    }
    if (!h) { if (!is_process) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    xh_bins *lbin = (xh_bins *)calloc(1, sizeof(xh_bins));
    if (!lbin) {
        if (!ext_base) tt_virtual_free(h, 0, MEM_RELEASE);
        if (!is_process) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    h->lbin = lbin;
    /* (fresh memory: every field is zero) */
    pthread_mutex_init(&h->lock, NULL);
    pthread_mutex_init(&h->inner, NULL);
    /* Windows RtlCreateHeap strips HEAP_TAIL_CHECKING_ENABLED (0x20), HEAP_FREE_CHECKING_ENABLED (0x40),
     * and HEAP_SHARED (0x04000000) unless enabled by NtGlobalFlag. */
    h->flags = (flags & ~0x04000060u) | dbg_flags;
    h->fixed = maximum != 0 && !ext_base;
    h->is_process = is_process;
    h->external_base = ext_base != nullptr;
    h->commit_routine = commit_fn;
    h->seg0.size = XHEAP_HDR + area + XFENCE;   /* (a fixed heap's segment may be mapped a little longer) */
    h->seg0.reserved = (h->fixed || is_process) ? h->seg0.size : sz;
    if (h->seg0.size < h->seg0.reserved) h->roomy = &h->seg0;
    h->keep = sz < XSEG_MIN ? XSEG_MIN : sz;   /* retain up to at least 1 MiB as the spare segment */
    h->next_grow = XSEG_MIN;
    h->fast_limit = h->fast_max = h->fast_room = XFAST_BYTES;
    if (is_process) {
        lfh_state *lfh = lfh_state_create();
        if (!lfh) {
            pthread_mutex_destroy(&h->lock); pthread_mutex_destroy(&h->inner);
            free(lbin);
            tt_virtual_free(h, 0, MEM_RELEASE);
            return NULL;
        }
        h->lfh = lfh;
    }
    DWORD force_flags = h->flags & ~(0x04000000u /* HEAP_SHARED */ | 0x80u /* HEAP_DISABLE_COALESCE_ON_FREE */
                                     | HEAP_GROWABLE_ | 0x1000u /* HEAP_PRIVATE */);
    xheap_hdr_init(h, h->flags, force_flags, is_process && !dbg);
    xh_format(h, &h->seg0, XHEAP_HDR, area);
    pthread_mutex_lock(&heaps_lock);
    h->gen = ++heaps_gen;
    __atomic_store_n(&heaps_live, heaps_live + 1, __ATOMIC_RELAXED);
    if (!is_process) {
        h->prev_heap = heaps_last;
        if (heaps_last) heaps_last->next_heap = h; else heaps_first = h;
        heaps_last = h;
    }
    __atomic_store_n(&h->sig, xheap_sig(h), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&heaps_lock);
    return h;
}

static WINAPI __attribute__((noinline, cold)) xheap *process_heap_init(void)
{
    pthread_mutex_lock(&ph_init_lock);
    xheap *h = __atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE);
    if (!h) {
        h = xheap_create_internal(HEAP_GROWABLE_, 0, 0, true);
        if (h) __atomic_store_n(&g_process_heap, h, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&ph_init_lock);
    return h;
}
static TT_AI xheap *process_heap(void)
{
    xheap *h = __atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE);
    return __builtin_expect(h != NULL, 1) ? h : process_heap_init();
}
HANDLE tt_get_process_heap(void) { return (HANDLE)process_heap(); }
extern "C" void tt_heap_peb_init(void)
{
    xheap *ph = process_heap();
    /* Win11 24H2 (26100): ntdll tracks process heaps internally (GetProcessHeaps);
     * PEB->NumberOfHeaps stays 0, MaximumNumberOfHeaps stays 16, and ProcessHeapsListIndex stays 0. */
    HANDLE *peb_heaps = (HANDLE *)(tt_peb + PEB_ProcessHeapsArray);
    peb_heaps[0] = (HANDLE)ph;
    *(HANDLE **)(tt_peb + PEB_ProcessHeaps) = peb_heaps;
    *(ULONG *)(tt_peb + PEB_MaximumNumberOfHeaps) = PEB_ProcessHeapsCap;
    *(ULONG *)(tt_peb + PEB_NumberOfHeaps) = 0u;
#if !TT_64
    tt_peb64_store_u32(PEB64_MaximumNumberOfHeaps, PEB_ProcessHeapsCap);
#endif
}
extern "C" void tt_heap_apply_debug_flags(void)
{
    pthread_mutex_lock(&heaps_lock);
    auto apply = [](xheap *x) {
        if (!x) return;
        x->flags |= HEAP_DEBUG_FLAGS_;
        __atomic_store_n(&x->hdr.Flags, x->hdr.Flags | HEAP_DEBUG_FLAGS_, __ATOMIC_RELEASE);
        __atomic_store_n(&x->hdr.ForceFlags, x->hdr.ForceFlags | HEAP_DEBUG_FLAGS_, __ATOMIC_RELEASE);
        __atomic_store_n(&x->hdr.FrontEndHeapType, (uint8_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&x->hdr.RequestedFrontEndHeapType, (uint8_t)0, __ATOMIC_RELEASE);
    };
    apply(__atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE));
    for (xheap *x = heaps_first; x; x = x->next_heap) apply(x);
    pthread_mutex_unlock(&heaps_lock);
}

static TT_AI void *heap_alloc_raw(size_t n, bool zero, size_t room = 0)
{
    xheap *h = process_heap();
    if (__builtin_expect(!h, 0)) return NULL;
    if (__builtin_expect(n <= LFH_MAX_SIZE, 1)) return lfh_alloc_process(h, n, zero);
    return xh_alloc_raw(h, n, zero, room);
}
static TT_AI void *heap_alloc(size_t n, bool zero, size_t room)
{
    return heap_alloc_raw(n, zero || tt_proton_heap_zero, room);
}

/* HeapCreate: NULL with the error set */
static HANDLE xheap_create(DWORD flags, SIZE_T initial, SIZE_T maximum)
{
    return (HANDLE)xheap_create_internal(flags, initial, maximum, false);
}
static void __attribute__((noinline, cold)) heap_meta_purge_heap(HANDLE h, std::vector<void *> *to_free);
/* (lookup and unlink are one step under heaps_lock: a second HeapDestroy finds nothing. The memory goes after it: bug: every
 * HeapCreate, HeapDestroy and ending thread waited until the pages of a large heap were freed) */
static WINAPI bool xheap_destroy(HANDLE hh)
{
    if (!hh || ((uintptr_t)hh & 0xFFFF)) return false;
    tt_undo_left();
    std::vector<void *> tag_ptrs_to_free;
    pthread_mutex_lock(&heaps_lock);
    xheap *h = NULL;
    for (xheap *x = heaps_first; x; x = x->next_heap) {
        if ((HANDLE)x == hh) { h = x; break; }
    }
    if (!h || h->is_process) {
        pthread_mutex_unlock(&heaps_lock);
        return false;
    }
    __atomic_store_n(&h->sig, (size_t)0, __ATOMIC_RELEASE);
    __atomic_fetch_or(&h->offlock, XH_DYING, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&xh_commit_waiters, __ATOMIC_SEQ_CST)) {
        __atomic_fetch_add(&xh_commit_gen, 1u, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, &xh_commit_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    }
    if (h->prev_heap) h->prev_heap->next_heap = h->next_heap; else heaps_first = h->next_heap;
    if (h->next_heap) h->next_heap->prev_heap = h->prev_heap; else heaps_last = h->prev_heap;
    __atomic_store_n(&heaps_live, heaps_live - 1, __ATOMIC_RELAXED);
    heap_meta_purge_heap(hh, &tag_ptrs_to_free);
    pthread_mutex_unlock(&heaps_lock);
    tt_undo_left();
    uint32_t my_pins = 0;
    pthread_t me = pthread_self();
    pthread_mutex_lock(&xh_pin_lock);
    for (xh_commit_pin *p = xh_pins_head; p; p = p->next)
        if (p->h == h && tt_pin_count(p)) my_pins++;
    pthread_mutex_unlock(&xh_pin_lock);
    pthread_t own = __atomic_load_n(&h->owner, __ATOMIC_ACQUIRE);
    if (!own) {
        pthread_mutex_lock(&h->lock);
        pthread_mutex_unlock(&h->lock);
        pthread_mutex_lock(&h->inner);
        pthread_mutex_unlock(&h->inner);
    } else if (!pthread_equal(own, me)) {
        tt::UnwindUndo noser_undo(nullptr, heap_noser_active_undo, /*at_end=*/true);
        {
            tt::NoStop ns;
            __atomic_fetch_add(&g_heap_noser_active, 1u, __ATOMIC_SEQ_CST);
            noser_undo.held((void *)1);
        }
        heap_noser_membarrier();
        pthread_mutex_lock(&h->inner);
        while (__atomic_load_n(&h->owner_in, __ATOMIC_ACQUIRE) != 0) sched_yield();
        pthread_mutex_unlock(&h->inner);
        {
            tt::NoStop ns;
            noser_undo.end();
            __atomic_fetch_sub(&g_heap_noser_active, 1u, __ATOMIC_ACQ_REL);
        }
    } else {
        pthread_mutex_lock(&h->inner);
        pthread_mutex_unlock(&h->inner);
    }
    extern void tt_futex_wait_look(uint32_t *word, uint32_t expected);
    bool only_exiter = false;
    for (;;) {
        if (tt_process_only_exiter()) { only_exiter = true; break; }
        uint32_t cur = __atomic_load_n(&h->offlock, __ATOMIC_ACQUIRE);
        if ((cur & ~XH_DYING) <= my_pins) break;
        tt_futex_wait_look(&h->offlock, cur);
    }
    if (my_pins || only_exiter) {
        pthread_mutex_lock(&xh_pin_lock);
        for (xh_commit_pin **pp = &xh_pins_head; *pp; ) {
            xh_commit_pin *p = *pp;
            if (p->h == h) {
                if (tt_pin_count(p)) { p->destroyed = true; pp = &p->next; }
                else if (only_exiter) { *pp = p->next; p->next = xh_pins_retired; __atomic_store_n(&xh_pins_retired, p, __ATOMIC_RELEASE); tt_retire_drain_mark(&g_xh_pins_drain_hook); }
                else pp = &p->next;
            } else {
                pp = &p->next;
            }
        }
        pthread_mutex_unlock(&xh_pin_lock);
    }
    xh_free_dead(h->seg0.next);
    xh_free_dead(h->dead_segs);
    xh_kept_drop(h->gen);
    if (h->lfh) {
        for (lfh_slab *s = h->lfh->slabs_head, *n; s; s = n) { n = s->next_all; tt_virtual_free(s, 0, MEM_RELEASE); }
        for (lfh_slab *s = h->dead_lfh_slabs, *n; s; s = n) { n = s->next_avail; tt_virtual_free(s, 0, MEM_RELEASE); }
        if (h->lfh->slab_set) {
            size_t ss_sz = (size_t)h->lfh->slab_set_cap * sizeof(lfh_slab *);
            tt_vm_unhide_range(h->lfh->slab_set, ss_sz);
            munmap(h->lfh->slab_set, ss_sz);
        }
        for (lfh_class &c : h->lfh->cls) {
            for (lfh_mag *m = c.depot, *n; m; m = n) { n = m->next; free(m); }
            pthread_mutex_destroy(&c.lock);
        }
        pthread_mutex_destroy(&h->lfh->slabs_lock);
        size_t lfh_sz = (sizeof(lfh_state) + 4095u) & ~(size_t)4095u;
        tt_vm_unhide_range(h->lfh, lfh_sz);
        munmap(h->lfh, lfh_sz);
    }
    const unsigned hgen = h->gen;
    free(h->lbin);
    free(h->segs);
    pthread_mutex_destroy(&h->lock); pthread_mutex_destroy(&h->inner);
    if (!h->external_base) tt_virtual_free(h, 0, MEM_RELEASE);   /* caller owns external_base */
    lfh_reserve_drop(lfh_reserve_max());   /* its part */
    for (void *p : tag_ptrs_to_free) tt_heap_free(p);
    for (lfh_tc_ref &r : lfh_tc_priv)   /* (other threads' caches of it are dropped when they are looked at) */
        if (r.gen == hgen && r.tc) { lfh_tc_clear(r.tc); free(r.tc); r = {}; }
    if (int pos = lfh_ovf_find(hgen); pos >= 0) {
        lfh_tcache *tc = lfh_tc_ovf[pos].tc;
        lfh_ovf_erase_at((unsigned)pos);
        lfh_tc_clear(tc);
        free(tc);
    }
    if (xh_tcache *t = xtc_p; t && t->h == h) { memset(t->bin, 0, sizeof t->bin); memset(t->n, 0, sizeof t->n); t->total = 0; t->h = NULL; t->seq++; }
    return true;
}
/* the whole heap, chunk by chunk: sizes, boundary tags, fences, block magics (lock held; fault-safe) */
static bool xh_check(xheap *h)
{
    for (xseg *s = &h->seg0; s; s = s->next) {
        xchunk *c = xh_first(s, h), *end = xh_fence(s, h);
        bool prev_used = true;
        while (c != end) {
            size_t cm = 0, sz = 0;
            if (!xh_peek_csize(c, &cm, &sz)) return false;
            if (sz < XMIN || (sz & (XALIGN - 1)) || (uint8_t *)c + sz > (uint8_t *)end) return false;
            if (prev_used && !(cm & XH_PINUSE)) return false;
            bool used = cm & XH_INUSE;
            if (used) {
                xheap *ch = NULL;
                bool live = false;
                if (!xh_peek_chunk_heap_raw(c, &ch) || ch != h || !xh_peek_live(c, &live)
                    || (!live && sz >= XALIGN * XTC_CLASSES && (sz < XTB_MIN || sz > XFIXED_MAX)))
                    return false;   /* (!live: cached or in a fast list) */
            } else {
                xchunk *nf = NULL;
                size_t ft = 0, nxm = 0;
                xchunk *nx = (xchunk *)((uint8_t *)c + sz);
                if ((!prev_used && !(cm & XH_PINUSE)) || !xh_peek_ptr(&xh_nextf(c), &nf)
                    || (nf && ((uintptr_t)nf & (XALIGN - 1)) != (XHDR & (XALIGN - 1)))
                    || !peek_inline(&nx->size, &nxm)
                    || (!(nxm & XH_PINUSE) && (!peek_inline((const size_t *)nx - 1, &ft) || ft != sz)))
                    return false;
            }
            prev_used = used;
            c = (xchunk *)((uint8_t *)c + sz);
        }
        size_t em = 0, esz = 0;
        if (!xh_peek_csize(c, &em, &esz) || !(em & XH_INUSE) || esz || (prev_used && !(em & XH_PINUSE))) return false;
    }
    return true;
}
/* O(1) cached xseg check and full-list fallback with 0-based region index (lock held) */
static inline xseg *xh_seg_match_cached(xheap *h, const void *a, BYTE *idx_out)
{
    if (xseg *w = h->walk_seg; w && (uintptr_t)a - (uintptr_t)xh_seg_base(w, h) < w->reserved) { *idx_out = h->walk_seg_idx; return w; }
    return NULL;
}
static xseg *xh_seg_of_idx(xheap *h, const void *a, BYTE *idx_out)
{
    BYTE idx = 0;
    for (xseg *s = &h->seg0; s; s = s->next, idx++) {
        if ((uintptr_t)a - (uintptr_t)xh_seg_base(s, h) < s->reserved) {
            h->walk_seg = s;
            h->walk_seg_idx = idx;
            *idx_out = idx;
            return s;
        }
    }
    return NULL;
}
extern "C" const int32_t __start_tt_peek_table[], __stop_tt_peek_table[];
/* Fault details recorded by the signal handler whenever tt_peek_resume catches a fault (async-signal-safe). */
__thread uintptr_t tt_peek_fault_addr;
__thread int tt_peek_fault_vm;
/* a fault at one of the inline reads: where to resume, or 0 (async-signal-safe). The build puts the table in address
 * order (gen/sort_peek_table.py), as every fault of a program comes through here */
extern "C" uintptr_t tt_peek_resume(uintptr_t pc)
{
    size_t lo = 0, hi = (size_t)(__stop_tt_peek_table - __start_tt_peek_table) / 2;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        const int32_t *e = __start_tt_peek_table + 2 * mid;
        uintptr_t at = (uintptr_t)e + e[0];
        if (at == pc) return (uintptr_t)(e + 1) + e[1];
        if (at < pc) lo = mid + 1; else hi = mid;
    }
    return 0;
}
/* titania --check-exports: the table is in order, and the search finds each entry and nothing before, behind or between */
bool tt_peek_table_ok(void)
{
    uintptr_t prev = 0;
    for (const int32_t *e = __start_tt_peek_table; e < __stop_tt_peek_table; e += 2) {
        uintptr_t at = (uintptr_t)e + e[0];
        if (at <= prev || tt_peek_resume(at) != (uintptr_t)(e + 1) + e[1]) return false;
        if (at - prev > 1 && (tt_peek_resume(at - 1) || tt_peek_resume(prev + 1) || tt_peek_resume(prev + (at - prev) / 2))) return false;
        prev = at;
    }
    return prev && !tt_peek_resume(prev + 1) && !tt_peek_resume(0) && !tt_peek_resume(UINTPTR_MAX);
}
/* What a pointer handed to HeapFree & co. is. Windows' heap validates the block and fails the call
 * (FALSE, ERROR_INVALID_PARAMETER) for a pointer that is none of its blocks, a block freed before, a
 * pointer into the middle of one; an address with nothing mapped is ERROR_NOACCESS. All checks are
 * O(1) reads that cannot fault (tt_peek_word); our own blocks cost one read and a compare.
 * Besides our blocks, a block from glibc's malloc (Titania code that hands out malloc memory) is
 * accepted when its chunk header is consistent: free() of anything else would abort the process
 * (glibc's "free(): invalid pointer", "double free detected in tcache") or corrupt the heap. */
enum heap_kind { HEAP_OURS, HEAP_GLIBC, HEAP_BAD, HEAP_NOACCESS, HEAP_PRIVATE };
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
    if (((uintptr_t)p & 15) || (uintptr_t)p <= 2 * SZ) return HEAP_BAD;
    /* Never misclassify an interior or freed pointer inside an LFH slab as a host glibc malloc chunk. */
    if (lfh_slab *s = lfh_slab_of(p)) {
        size_t sw = 0;
        if (peek_inline(&s->sig, &sw) && (sw == lfh_slab_sig(s) || sw == ~lfh_slab_sig(s))) return HEAP_BAD;   /* (~: one of the reserve) */
    }
    /* A thread's own stack is never a glibc malloc chunk (prevents stack-adjacent values like MEM_PRIVATE
     * 0x20000 from false-matching an adjacent mapping 128 KiB past the stack top). Read live guest TEB first. */
    if (tt_thread *t = tt_thread_has_teb() ? tt_current() : nullptr; t) {
        uintptr_t lo = 0, hi = 0;
        uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
        if (teb) {
            void *v = nullptr;
            if (tt_peek_ptr(teb + TEB_StackLimit, &v)) lo = (uintptr_t)v;
            if (tt_peek_ptr(teb + TEB_StackBase, &v)) hi = (uintptr_t)v;
        }
        if (!lo) lo = (uintptr_t)__atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
        if (!hi) hi = (uintptr_t)__atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE);
        if (lo && hi && (uintptr_t)p >= lo && (uintptr_t)p < hi)
            return HEAP_BAD;
    }
    if (w & 2) {   /* an mmapped chunk: page-aligned at both ends, as glibc's munmap_chunk checks */
        size_t prev;
        if (w & 4 || !tt_peek_word((const size_t *)p - 2, &prev)) return HEAP_BAD;
        uintptr_t chunk = (uintptr_t)p - 2 * SZ;
        if (((chunk - prev) & 4095) || ((prev + sz) & 4095) || sz < 4096) return HEAP_BAD;
        return HEAP_GLIBC;
    }
    /* glibc mmaps every block above its largest mmap threshold (DEFAULT_MMAP_THRESHOLD_MAX: 512 KiB on 32-bit,
     * 32 MiB on 64-bit), so a bigger "size" in front of p is no heap chunk (bug: up to 1 GiB / 1 TiB passed,
     * and interior pointers such as Unity's LocalFree(argv + 1) reached free() and aborted) */
    if (sz < 4 * SZ || (sz & 15) || sz > (SZ == 8 ? (size_t)32 << 20 : (size_t)512 << 10)) return HEAP_BAD;
    /* the next chunk says this one is in use, and its size is one glibc writes (a fencepost: 2 * SZ; the top chunk
     * may be larger than the cap) */
    if (!tt_peek_word((const size_t *)((uintptr_t)p - 2 * SZ + sz) + 1, &v) || !(v & 1)) return HEAP_BAD;
    if ((v & ~(size_t)7) < 2 * SZ || (uint64_t)(v & ~(size_t)7) > ((uint64_t)1 << (SZ == 8 ? 40 : 30))) return HEAP_BAD;
    /* freed into a tcache already: a double free glibc would abort on */
    size_t key = glibc_tcache_key();
    if (key && tt_peek_word((const size_t *)p + 1, &v) && v == key) return HEAP_BAD;
    return HEAP_GLIBC;
}
static TT_AI bool lfh_valid_slot(const void *p, lfh_slab **out_slab)
{
    if (((uintptr_t)p & 15) != 0) return false;
    lfh_slab *s = lfh_slab_of(p);
    if (!peek_is(&s->sig, lfh_slab_sig(s))) return false;   /* (nothing can be read at 0 either) */
    uint32_t ci = s->cls;
    if (__builtin_expect(ci >= LFH_NCLASSES, 0)) return false;
#ifdef __x86_64__
    /* Single 64-bit load of {recip, stride} frees ci immediately so 4-arg callers (tt_HeapReAlloc) need 0 callee-saved regs. */
    uint64_t pair;
    memcpy(&pair, &lfh_recip_tbl.e[ci], sizeof pair);
    if (__builtin_expect(s->stride != (uint32_t)(pair >> 32), 0)) return false;
    uint64_t recip = (uint32_t)pair;
    __asm__("" : "+r"(recip));   /* zero-extend in-place so 4-arg tt_HeapReAlloc needs 0 callee-saved regs */
    uint32_t off = (uint32_t)((uintptr_t)p - (uintptr_t)s) - (uint32_t)(LFH_SLAB_HDR + LFH_SLOT_HDR);   /* (below the first slot: far beyond the last) */
    uint64_t q = (uint64_t)off * recip;
    if ((uint32_t)q >= (uint32_t)recip) return false;
    if ((uint32_t)(q >> 32) >= s->capacity) return false;
#else   /* (a 64-bit variable makes GCC align the stack in every function this is part of) */
    const auto &re = lfh_recip_tbl.e[ci];
    if (__builtin_expect(s->stride != re.stride, 0)) return false;
    uint32_t off = (uint32_t)((uintptr_t)p - (uintptr_t)s) - (uint32_t)(LFH_SLAB_HDR + LFH_SLOT_HDR);
    uint32_t slot, left;
    __asm__("mull %3" : "=a"(left), "=d"(slot) : "0"(off), "m"(re.recip) : "cc");
    if (left >= re.recip || slot >= s->capacity) return false;
#endif
    if (out_slab) *out_slab = s;
    return true;
}
static inline heap_kind heap_classify(const void *p)
{
    size_t w;
    if (__builtin_expect((uintptr_t)p < 2 * sizeof(size_t) || !peek_inline((const size_t *)p - 1, &w), 0)) return HEAP_NOACCESS;
    if (__builtin_expect(w == heap_magic(p), 1)) return lfh_valid_slot(p, NULL) ? HEAP_OURS : HEAP_BAD;
    if (xh_match_live(p, w)) return HEAP_PRIVATE;
    return glibc_chunk(p, w);
}
static DWORD heap_kind_error(heap_kind k) { return k == HEAP_NOACCESS ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER; }
static WINAPI __attribute__((noinline, cold)) void *ms_heap_alloc_init(size_t n, bool zero) { return heap_alloc(n, zero); }
static WINAPI __attribute__((noinline, cold)) void *ms_xh_alloc(xheap *h, size_t n, bool zero) { return xh_alloc(h, n, zero); }
static TT_FAR_FN uintptr_t ms_heap_alloc_full(uintptr_t n, uintptr_t zero)
{
    xheap *ph = __atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!ph, 0)) return (uintptr_t)ms_heap_alloc_init(n, zero);
    return (uintptr_t)(n <= LFH_MAX_SIZE ? lfh_alloc_process(ph, n, zero || tt_proton_heap_zero) : ms_xh_alloc(ph, n, zero));
}
static TT_FAR_FN uintptr_t ms_heap_alloc_empty(uintptr_t n, uintptr_t ci_zero)   /* the thread's magazine is empty; class * 2 + zero */
{
    lfh_tcache *tc = lfh_tc_p;
    if (!tc) __builtin_unreachable();
    return (uintptr_t)lfh_alloc_slow_here(tc, __atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE), (unsigned)ci_zero >> 1, n, (ci_zero & 1) || tt_proton_heap_zero);
}
WINAPI TT_NOSP void *tt_heap_alloc_ms(size_t n, bool zero)
{
    unsigned empty = 0;
    void *p = lfh_alloc_quick(__atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE), n, zero, &empty);
    return __builtin_expect(p != NULL, 1) ? p : (void *)TT_FAR_PICK(empty, ms_heap_alloc_empty, ms_heap_alloc_full, n, empty ? (empty - 1) * 2 + zero : zero);
}
WINAPI TT_NOSP void *tt_heap_alloc(size_t n, bool zero) { return tt_heap_alloc_ms(n, zero); }
/* free a block: 0, or the error (ERROR_INVALID_PARAMETER, ERROR_NOACCESS) for a pointer that is no
 * live block (Unity calls LocalFree(argv + 1) on the CommandLineToArgvW result; double frees) */
static __attribute__((noinline, cold)) DWORD heap_free_other_sysv(void *p, heap_kind k)
{
    if (k == HEAP_GLIBC) { free(p); return 0; }
    if (k == HEAP_PRIVATE) return xh_free(p);
    static int warned;
    if (warned++ < 3) TT_TRACE("free of an invalid heap pointer %p refused\n", p);
    return heap_kind_error(k);
}
static WINAPI __attribute__((noinline, cold)) DWORD heap_free_other(void *p, heap_kind k)
{
    return heap_free_other_sysv(p, k);
}
static TT_AI DWORD heap_free_fallback(void *p, size_t w)
{
    if (xh_match_live(p, w)) return xh_free(p);
    return heap_free_other_sysv(p, glibc_chunk(p, w));
}
static WINAPI __attribute__((noinline, cold)) DWORD ms_heap_free_fallback(void *p, size_t w) { return heap_free_fallback(p, w); }
static WINAPI void __attribute__((noinline, cold)) heap_user_info_erase(const void *p);
static WINAPI void __attribute__((noinline, cold)) heap_user_info_move(const void *old_p, const void *new_p);
static WINAPI void __attribute__((noinline, cold)) heap_user_info_detach_inline_slow(const void *p);
static TT_AI void heap_user_info_detach_inline(const void *p)
{
    if (__builtin_expect(heap_user_info_maybe(p), 0)) heap_user_info_detach_inline_slow(p);
}
/* a block HeapReAlloc moves takes its RtlSetUserValueHeap values along, before p is freed: freed first, another thread
 * could get p and have its values moved away (bug: moved after the free) */
static TT_AI void heap_user_info_moved(const void *p, const void *q)
{
    if (__builtin_expect(heap_user_info_maybe(p), 0)) heap_user_info_move(p, q);
}
/* (RtlSetUserValueHeap/RtlSetUserFlagsHeap values live in the block, so every free drops them: LocalFree/GlobalFree too.
 * Bug: only HeapFree did, a later block at the address inherited them) */
template <bool FAR = false> static TT_AI DWORD heap_free_status(void *p)   /* (FAR: in a function that hot paths do not enter) */
{
    if (!p) return 0;
    if (__builtin_expect(heap_user_info_maybe(p), 0)) heap_user_info_erase(p);
    size_t w;
    if (__builtin_expect((uintptr_t)p < 2 * sizeof(size_t) || !peek_inline((const size_t *)p - 1, &w), 0)) return heap_free_other(p, HEAP_NOACCESS);
    if (__builtin_expect(w == heap_magic(p), 1)) {
        lfh_slab *s = NULL;
        if (__builtin_expect(lfh_valid_slot(p, &s), 1)) return lfh_free<!FAR>(p, s);
        return heap_free_other(p, HEAP_BAD);
    }
    return FAR ? heap_free_fallback(p, w) : ms_heap_free_fallback(p, w);
}
/* p is a live block in a slot: the slab; NULL: something else */
static TT_AI lfh_slab *lfh_live_slab(void *&p)
{
    lfh_slab *s;
    if (__builtin_expect(!p || ((uintptr_t)p & 15) || !peek_is((const size_t *)p - 1, heap_magic(p)) || !lfh_valid_slot(p, &s), 0)) return NULL;
    __asm__("" : "+r"(p));   /* GCC keeps no value made from p over all of this: HeapFree has no register for them, and a stack frame costs more than the two instructions */
    return s;
}
bool tt_heap_free_checked(void *p) { return !heap_free_status<true>(p); }
static TT_FAR_FN uintptr_t ms_heap_free_full(uintptr_t p, uintptr_t claimed)
{
    if (__builtin_expect(claimed != 0, 0)) {
        if (__builtin_expect(heap_user_info_maybe((void *)p), 0)) heap_user_info_erase((void *)p);
        lfh_slab *s = lfh_slab_of((void *)p);
        return lfh_free_slow_sysv(lfh_tc_p, s->heap, (void *)p, s->cls, true);
    }
    return heap_free_status<true>((void *)p);
}
static TT_AI void heap_free_ms_body(void *p)
{
    if (!p) return;
    uintptr_t claimed = 0;
    if (lfh_slab *s = lfh_live_slab(p); __builtin_expect(s != NULL, 1)) {
        const xheap *h = s->heap;
        lfh_tcache *tc;
        if (__builtin_expect(h->is_process && !word_set(&h->owner) && !heap_user_info_maybe(p)
                             && (tc = lfh_tc_p) != NULL && lfh_claim(p), 1)) {
            __atomic_signal_fence(__ATOMIC_ACQ_REL);
            if (__builtin_expect(lfh_tc_push_claimed(tc, s->cls, p), 1)) return;
            claimed = 1;
        }
    }
    (void)TT_COLD_CALL(ms_heap_free_full, p, claimed);
}
WINAPI TT_NOSP void tt_heap_free_ms(void *p) { heap_free_ms_body(p); }
CDECL TT_NOSP void tt_heap_free_cdecl(void *p) { heap_free_ms_body(p); }
void (tt_heap_free)(void *p) { heap_free_status<true>(p); }
/* the block's size; (size_t)-1 for a pointer that is no block */
size_t tt_heap_size(const void *p)
{
    if (!p) return 0;
    heap_kind k = heap_classify(p);
    if (k == HEAP_OURS) return ((const size_t *)p)[-2];
    if (k == HEAP_PRIVATE) return xh_user_size(p);
    return k == HEAP_GLIBC ? malloc_usable_size((void *)p) : (size_t)-1;
}
static WINAPI __attribute__((noinline, cold)) size_t ms_heap_size_ms_slow(const void *p)
{
    return tt_heap_size(p);
}
WINAPI TT_NOSP size_t tt_heap_size_ms(const void *p)
{
    size_t w;
    if (__builtin_expect((uintptr_t)p >= 2 * sizeof(size_t) && ((uintptr_t)p & 15) == 0 &&
                         peek_inline((const size_t *)p - 1, &w) && w == heap_magic(p), 1))
        return ((const size_t *)p)[-2];
    return ms_heap_size_ms_slow(p);
}
/* In-place LFH slot resize, serializing via xh_enter when HeapLock (h->owner) is held.
 * Returns 1 if resized in place, 0 if caller must move/fail (*err_out non-zero if p became invalid). */
static int lfh_resize_in_place(void *p, lfh_slab *s, size_t n, bool zero, bool in_place_only, DWORD *err_out)
{
    xheap *h = s->heap;
    xh_held taken = (xh_held)0;
    uint32_t cap = 0;
    size_t old = 0;
    if (__builtin_expect(__atomic_load_n(&h->owner, __ATOMIC_ACQUIRE) != 0, 0)) {
        taken = xh_enter(h);
        heap_kind rk = heap_classify(p);
        if (rk != HEAP_OURS) { xh_leave(h, taken); if (err_out) *err_out = heap_kind_error(rk); return 0; }
        s = lfh_slab_of(p);
        if (!tt_peek_u32(&s->cap, &cap) || !tt_peek_word((const size_t *)p - 2, &old)) {
            xh_leave(h, taken);
            if (err_out) *err_out = 998 /* ERROR_NOACCESS */;
            return 0;
        }
    } else {
        cap = s->cap;
        old = ((size_t *)p)[-2];
    }
    if (n > cap || (!in_place_only && cap > 256 && n * 4 < cap)) {
        if (taken) xh_leave(h, taken);
        return 0;
    }
    heap_user_info_detach_inline(p);
    if (taken) {
        tt_peek_fault_vm = 0;
        if (!tt_poke(&((size_t *)p)[-2], n)) {
            xh_leave(h, taken);
            tt_raise_guest_fault(true);
            ((size_t *)p)[-2] = n;
            if (zero && n > old) heap_zero((uint8_t *)p + old, n - old);
            return 1;
        }
        size_t done = 0;
        tt_peek_fault_vm = 0;
        bool zok = !(zero && n > old) || tt_poke_zero((uint8_t *)p + old, n - old, &done);
        xh_leave(h, taken);
        if (!zok) {
            size_t rem = (n - old) - done;
            uint8_t *dst = (uint8_t *)p + old + done;
            tt_raise_guest_fault(true);
            while (rem) {
                size_t part = 0;
                tt_peek_fault_vm = 0;
                if (tt_poke_zero(dst, rem, &part)) break;
                dst += part; rem -= part;
                tt_raise_guest_fault(true);
            }
        }
        return 1;
    }
    ((size_t *)p)[-2] = n;
    if (zero && n > old) heap_zero((uint8_t *)p + old, n - old);
    return 1;
}
/* resize one of our blocks without moving it: shrinking always works, growing while the slab slot
 * or xheap chunk has room (HEAP_REALLOC_IN_PLACE_ONLY; LocalReAlloc of a fixed or locked block) */
static bool heap_resize_in_place(void *p, size_t n, bool commit, bool zero = false, DWORD *err_out = nullptr)
{
    if (err_out) *err_out = 0;
    if (!p) return false;
    heap_kind k = heap_classify(p);
    if (k == HEAP_PRIVATE) {
        heap_user_info_detach_inline(p);
        return xh_resize_in_place(p, n, commit);
    }
    if (k == HEAP_OURS) return lfh_resize_in_place(p, lfh_slab_of(p), n, zero, true, err_out) != 0;
    return false;
}
bool tt_heap_resize_in_place(void *p, size_t n) { return heap_resize_in_place(p, n, false); }
/* a block had `old` bytes and has n: where the ones end that anything was ever written to. The pages a big block gets when it
 * grows are zero, as it gives back those behind its end when it is made smaller (+ 64: what heap_alloc_user_info has behind the
 * block). Bug: HEAP_ZERO_MEMORY and GMEM_ZEROINIT wrote to all of them, 64 MB for a block that was to be filled later */
static inline size_t heap_written_end(const void *p, size_t old, size_t n)
{
    if (n <= LFH_MAX_SIZE || !(xh_chunk(p)->size & XH_VBLK)) return n;
    size_t end = (((uintptr_t)p + old + 64 + 0xFFF) & ~(uintptr_t)0xFFF) - (uintptr_t)p;
    return end < n ? end : n;
}
static inline void heap_zero_grown(void *p, size_t old, size_t n) { if (n > old) heap_zero((uint8_t *)p + old, heap_written_end(p, old, n) - old); }
/* NULL with *err set for a pointer that is no block (the block stays as it was) */
static void *heap_realloc_status(void *p, size_t n, bool zero_new, DWORD *err)
{
    *err = 0;
    bool z = zero_new || tt_proton_heap_zero;
    if (!p) return heap_alloc(n, z);
    heap_kind k = heap_classify(p);
    if (k == HEAP_BAD || k == HEAP_NOACCESS) { *err = heap_kind_error(k); return NULL; }
    if (k == HEAP_GLIBC) {                                          /* migrate a glibc block into the process heap */
        size_t old = malloc_usable_size(p);
        void *q = heap_alloc_raw(n, false);
        if (q) {
            size_t cp = old < n ? old : n;
            if (cp) memcpy(q, p, cp);
            if (z) heap_zero_grown(q, old, n);
            heap_user_info_moved(p, q);
            free(p);
        }
        return q;
    }
    if (k == HEAP_PRIVATE) {                                        /* stays in its owning heap (private or process large) */
        xheap *h = xh_chunk_heap(p);
        if (!h) { *err = ERROR_INVALID_PARAMETER; return NULL; }
        size_t old = xh_user_size(p);
        heap_user_info_detach_inline(p);
        int hdr_fault = 0;
        for (;;) {
            if (xh_resize_in_place(p, n, true, &hdr_fault)) { if (z) heap_zero_grown(p, old, n); return p; }
            if (!hdr_fault) break;
            tt_raise_guest_fault(hdr_fault > 0);
            hdr_fault = 0;
        }
        if (__atomic_load_n(&h->lfh, __ATOMIC_ACQUIRE) && n <= LFH_MAX_SIZE) {   /* large block shrinking into LFH */
            void *q = lfh_alloc_raw(h, n, false);
            if (q) {
                size_t cp = old < n ? old : n;
                if (cp) memcpy(q, p, cp);
                if (z) heap_zero_grown(q, old, n);
                heap_user_info_moved(p, q);
                xh_free(p);
            }
            return q;
        }
        void *q = xh_alloc_raw(h, n, false, xh_room(old, n));
        if (q) {
            size_t cp = old < n ? old : n;
            if (cp) memcpy(q, p, cp);
            if (z) heap_zero_grown(q, old, n);
            heap_user_info_moved(p, q);
            /* (a larger one at once back to the heap: a block that grows step by step finds more room there than in the thread's cache) */
            if (xh_csize(xh_chunk(p)) >= XTB_MIN) xh_free_locked(h, xh_chunk(p), p); else xh_free(p);
        }
        return q;
    }
    /* HEAP_OURS: LFH slab slot */
    lfh_slab *s = lfh_slab_of(p);
    xheap *h = s->heap;
    if (n <= s->cap && !(s->cap > 256 && n * 4 < s->cap)) {
        if (lfh_resize_in_place(p, s, n, z, false, err)) return p;
        if (*err) return NULL;
        s = lfh_slab_of(p);
        h = s->heap;
    }
    size_t old = ((size_t *)p)[-2];
    void *q = n <= LFH_MAX_SIZE ? lfh_alloc_raw(h, n, false) : xh_alloc_raw(h, n, false, xh_room(old, n));
    if (!q) return NULL;
    size_t cp = old < n ? old : n;
    if (cp) memcpy(q, p, cp);
    if (z) heap_zero_grown(q, old, n);
    heap_user_info_moved(p, q);
    lfh_free(p, s);
    return q;
}
static WINAPI __attribute__((noinline, cold)) void *ms_heap_realloc_ms_slow(void *p, size_t n, bool zero_new)
{
    DWORD e;
    return heap_realloc_status(p, n, zero_new, &e);
}
WINAPI TT_NOSP void *tt_heap_realloc_ms(void *p, size_t n, bool zero_new)
{
    size_t w;
    lfh_slab *s = NULL;
    if (__builtin_expect((uintptr_t)p >= 2 * sizeof(size_t) && peek_inline((const size_t *)p - 1, &w) &&
                         w == heap_magic(p) && lfh_valid_slot(p, &s) && !word_set(&s->heap->owner) &&
                         !heap_user_info_maybe(p), 1)) {
        size_t cap = s->cap;
        if (__builtin_expect(n <= cap && !(cap > 256 && n * 4 < cap), 1)) {
            size_t old = ((size_t *)p)[-2];
            if (__builtin_expect(!((zero_new || tt_proton_heap_zero) && n > old), 1)) {
                ((size_t *)p)[-2] = n;
                return p;
            }
        }
    }
    return ms_heap_realloc_ms_slow(p, n, zero_new);
}
void *tt_heap_realloc(void *p, size_t n, bool zero_new)
{
    DWORD e;
    return heap_realloc_status(p, n, zero_new, &e);
}

extern "C" WINAPI bool tt_thread_has_teb_ms(void);   /* process_thread.cpp: 0-spill ms_abi leaf */
static TT_COLD_FN uintptr_t get_process_heap_cold(uintptr_t, uintptr_t)
{
    return (uintptr_t)process_heap();
}
static WINAPI TT_NOSP HANDLE tt_GetProcessHeap(void)
{
    if (__builtin_expect(tt_thread_has_teb_ms(), 1)) {
        uint8_t *peb = *(uint8_t *volatile *)(tt_teb() + TEB_Peb);
        if (__builtin_expect(peb != NULL, 1)) return *(HANDLE volatile *)(peb + PEB_ProcessHeap);
    }
    return (HANDLE)TT_COLD_CALL(get_process_heap_cold, 0, 0);
}
static WINAPI HANDLE tt_HeapCreate(DWORD f, SIZE_T i, SIZE_T m) { return xheap_create(f | 0x1000u /* HEAP_CLASS_1 */, i, m); }
/* Windows (RtlDestroyHeap): the process heap cannot go; another handle that is no heap (one destroyed
 * before, too) fails with ERROR_INVALID_HANDLE. Bug: TRUE for anything */
static WINAPI bool __attribute__((noinline, cold)) heap_compat_set(HANDLE h, ULONG val);

static WINAPI BOOL tt_HeapDestroy(HANDLE h)
{
    if (!xheap_destroy(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
/* a handle other than the process heap's: a private heap, else (as before) the process heap */
/* a failed HeapAlloc/HeapReAlloc (no memory): ERROR_NOT_ENOUGH_MEMORY, and with HEAP_GENERATE_EXCEPTIONS (the call's
 * flags or the heap's) STATUS_NO_MEMORY raised, as RtlAllocateHeap does. Bug: the flag was ignored, which
 * mattered once fixed-size heaps could fill up */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI __attribute__((noinline, cold)) void heap_no_memory(HANDLE h, DWORD flags)
{
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    if (xheap *x = xheap_lookup(h)) flags |= x->flags;
    if (flags & HEAP_GENERATE_EXCEPTIONS_) {
        tt_RaiseException(0xC0000017 /* STATUS_NO_MEMORY */, 1 /* EXCEPTION_NONCONTINUABLE */, 0, NULL);
    }
}
/* Windows turns LFH on by itself for a heap that gets 18 allocations of one small size in a row (Wine's heap tests);
 * not for HEAP_NO_SERIALIZE or fixed-size heaps. Only HeapQueryInformation sees it: Titania's heaps work alike */
static __attribute__((noinline, cold)) void lfh_auto_note(xheap *x, HANDLE h, size_t n)
{
    unsigned c = (unsigned)((n + 15) >> 4);
    /* plain loads and stores, no locked ops on the shared line: a lost count between threads only delays the switch */
    if (__atomic_load_n(&x->lfh_class, __ATOMIC_RELAXED) != c) {
        __atomic_store_n(&x->lfh_class, c, __ATOMIC_RELAXED);
        __atomic_store_n(&x->lfh_run, 1u, __ATOMIC_RELAXED);
        return;
    }
    unsigned run = __atomic_load_n(&x->lfh_run, __ATOMIC_RELAXED) + 1;
    __atomic_store_n(&x->lfh_run, run, __ATOMIC_RELAXED);
    if (run < 0x12) return;
    if (!__atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE) && !(__atomic_load_n(&x->hdr.ForceFlags, __ATOMIC_ACQUIRE) & HEAP_DEBUG_FLAGS_)) {
        if (lfh_state *lfh = lfh_state_create()) {
            lfh_state *exp = NULL;
            if (!__atomic_compare_exchange_n(&x->lfh, &exp, lfh, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                size_t lfh_sz = (sizeof(lfh_state) + 4095u) & ~(size_t)4095u;
                tt_vm_unhide_range(lfh, lfh_sz);
                munmap(lfh, lfh_sz);
            }
        }
    }
    xheap_mark_lfh(x);
    heap_compat_set(h, 2u);
}
static __attribute__((noinline)) void *heap_alloc_other_sysv(HANDLE h, size_t n, bool zero)
{
    xheap *x = xheap_lookup(h);
    if (!x) x = process_heap();
    if (!x) return NULL;
    if (__builtin_expect(!__atomic_load_n(&x->lfh_on, __ATOMIC_RELAXED), 0) && !x->is_process && n <= 0x4000 && !(x->flags & 1) && !x->fixed && !x->external_base)
        lfh_auto_note(x, h, n);
    lfh_state *lfh = __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE);
    return lfh && n <= LFH_MAX_SIZE ? lfh_alloc_raw(x, n, zero || tt_proton_heap_zero) : xh_alloc(x, n, zero);
}
static WINAPI __attribute__((noinline)) void *heap_alloc_other(HANDLE h, size_t n, bool zero)
{
    return heap_alloc_other_sysv(h, n, zero);
}
static WINAPI __attribute__((noinline, cold)) void *heap_alloc_user_info(HANDLE h, DWORD flags, SIZE_T n);
static WINAPI TT_NOSP void *tt_HeapAlloc(HANDLE h, DWORD flags, SIZE_T n);
static WINAPI TT_NOSP BOOL tt_HeapFree(HANDLE h, DWORD f, void *p);
static WINAPI TT_NOSP void *tt_HeapReAlloc(HANDLE h, DWORD flags, void *p, SIZE_T n);
/* the calls with HEAP_NO_SERIALIZE, out of line: the same call with tt_heap_noser set (see there)
 * shortcut: HeapValidate and HeapCompact with the flag still wait for a HeapLock holder; give them the same detour
 * when a program is seen to need it. */
/* only while some thread holds the heap by HeapLock: a program that passes the flag with every call pays one test */
static TT_AI bool heap_noser_needed(HANDLE h) { xheap *x = xheap_lookup(h); return x && __atomic_load_n(&x->owner, __ATOMIC_RELAXED) != 0; }
static WINAPI __attribute__((noinline, cold)) void *heap_noser_call(HANDLE h, DWORD flags, void *p, SIZE_T n, int op)
{
    tt::UnwindUndo noser_undo(nullptr, heap_noser_active_undo, /*at_end=*/true);
    {
        tt::NoStop ns;
        __atomic_fetch_add(&g_heap_noser_active, 1u, __ATOMIC_SEQ_CST);
        noser_undo.held((void *)1);
    }
    heap_noser_membarrier();
    uintptr_t was = tt_heap_noser;
    tt_heap_noser = (uintptr_t)__builtin_frame_address(0);
    void *r = op == 0 ? tt_HeapAlloc(h, flags & ~1u, n) : op == 1 ? (void *)(uintptr_t)tt_HeapFree(h, flags & ~1u, p) : tt_HeapReAlloc(h, flags & ~1u, p, n);
    tt_heap_noser = was;
    {
        tt::NoStop ns;
        noser_undo.end();
        __atomic_fetch_sub(&g_heap_noser_active, 1u, __ATOMIC_ACQ_REL);
    }
    return r;
}
template <bool BIG> static TT_AI uintptr_t heap_alloc_way(uintptr_t heap, uintptr_t flags_, uintptr_t n)
{
    const HANDLE h = (HANDLE)heap;
    const DWORD flags = (DWORD)flags_;
    if (__builtin_expect(flags & 1 /* HEAP_NO_SERIALIZE */, 0) && __builtin_expect(heap_noser_needed(h), 0)) return (uintptr_t)heap_noser_call(h, flags, nullptr, n, 0);
    if (__builtin_expect(flags & (0xF00u | 0x60u) /* HEAP_ADD_USER_INFO | user flags | debug alloc flags */, 0)) return (uintptr_t)heap_alloc_user_info(h, flags, n);
    bool zero = (flags & HEAP_ZERO_MEMORY) || tt_proton_heap_zero;
    xheap *x = xheap_lookup(h);
    auto other = [&](HANDLE hh, size_t nn, bool z) { return BIG ? heap_alloc_other_sysv(hh, nn, z) : heap_alloc_other(hh, nn, z); };
    void *p = !x ? other(h, n, zero)
        : !BIG && !x->is_process && __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE) ? lfh_alloc_private_here(x, n, zero)
        : x->is_process ? (BIG ? xh_alloc(x, n, zero) : lfh_alloc_process(x, n, zero))
        : other(h, n, zero);
    if (__builtin_expect(!p, 0)) heap_no_memory(h, flags);
    return (uintptr_t)p;
}
/* (two functions: only the one for blocks above LFH_MAX_SIZE calls what saves the XMM registers on x64) */
#if TT_64
static TT_FAR_FN uintptr_t heap_alloc_full(uintptr_t h, uintptr_t flags, uintptr_t n) { return heap_alloc_way<false>(h, flags, n); }
static TT_FAR_FN uintptr_t heap_alloc_big(uintptr_t h, uintptr_t flags, uintptr_t n) { return heap_alloc_way<true>(h, flags, n); }
/* h is the process heap, n small and no flag special */
static TT_FAR_FN uintptr_t heap_alloc_next(uintptr_t h, uintptr_t flags, uintptr_t n)
{
    void *p = lfh_alloc_next((xheap *)h, n, (flags & HEAP_ZERO_MEMORY) || tt_proton_heap_zero);
    return __builtin_expect(p != NULL, 1) ? (uintptr_t)p : heap_alloc_full(h, flags, n);
}
#else   /* (two registers for three arguments: a is { flags, n }) */
static TT_FAR_FN uintptr_t heap_alloc_full(uintptr_t h, uintptr_t a) { return heap_alloc_way<false>(h, ((const uintptr_t *)a)[0], ((const uintptr_t *)a)[1]); }
static TT_FAR_FN uintptr_t heap_alloc_big(uintptr_t h, uintptr_t a) { return heap_alloc_way<true>(h, ((const uintptr_t *)a)[0], ((const uintptr_t *)a)[1]); }
static TT_FAR_FN uintptr_t heap_alloc_next(uintptr_t h, uintptr_t a)
{
    void *p = lfh_alloc_next((xheap *)h, ((const uintptr_t *)a)[1], (((const uintptr_t *)a)[0] & HEAP_ZERO_MEMORY) || tt_proton_heap_zero);
    return __builtin_expect(p != NULL, 1) ? (uintptr_t)p : heap_alloc_full(h, a);
}
#endif
static WINAPI TT_NOSP void *tt_HeapAlloc(HANDLE h, DWORD flags, SIZE_T n)
{
    xheap *ph = __atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE);
    bool usual = false;
    if (__builtin_expect(h == (HANDLE)ph && !(flags & (0xF00u | 0x60u)), 1)) {   /* (HEAP_NO_SERIALIZE differs only while someone has the lock) */
        if (void *p = lfh_alloc_quick(ph, n, flags & HEAP_ZERO_MEMORY)) return p;
        usual = true;
    }
#if TT_64
    return (void *)(n > LFH_MAX_SIZE ? heap_alloc_big : usual ? heap_alloc_next : heap_alloc_full)((uintptr_t)h, flags, n);   /* (one call for all: far_call.h) */
#else
    const uintptr_t a[2] = { flags, n };
    if (usual && n <= LFH_MAX_SIZE) return (void *)TT_COLD_CALL(heap_alloc_next, h, a);
    return (void *)TT_FAR_PICK(n <= LFH_MAX_SIZE, heap_alloc_full, heap_alloc_big, h, a);
#endif
}
static TT_AI BOOL heap_free_answer(DWORD e)
{
    if (__builtin_expect(!e, 1)) return TRUE;
    tt_set_last_error(e);
    return FALSE;
}
/* p is a live block in a slot, but not one for lfh_free_quick: a private heap's, the magazine is full, HeapLock, user values; h as in heap_free_full */
static TT_FAR_FN uintptr_t heap_free_slot(uintptr_t h, uintptr_t p)
{
    if (__builtin_expect(p & 1u, 0)) {
        void *blk = (void *)(p & ~(uintptr_t)1u);
        if (__builtin_expect(heap_user_info_maybe(blk), 0)) heap_user_info_erase(blk);
        lfh_slab *s = lfh_slab_of(blk);
        return heap_free_answer(lfh_free_slow_sysv(lfh_tc_p, s->heap, blk, s->cls, true));
    }
    if (h && __builtin_expect(heap_noser_needed((HANDLE)h), 0)) return (uintptr_t)heap_noser_call((HANDLE)h, 1, (void *)p, 0, 1);
    if (__builtin_expect(heap_user_info_maybe((void *)p), 0)) heap_user_info_erase((void *)p);
    lfh_slab *s = lfh_slab_of((void *)p);
    xheap *x = s->heap;
    return heap_free_answer(x->is_process ? lfh_free((void *)p, s) : lfh_free_to(x, (void *)p, s->cls, false));
}
/* h: with HEAP_NO_SERIALIZE only, else NULL; p is not NULL */
static TT_FAR_FN uintptr_t heap_free_full(uintptr_t h, uintptr_t p)
{
    if (!p) __builtin_unreachable();
    if (h && __builtin_expect(heap_noser_needed((HANDLE)h), 0)) return (uintptr_t)heap_noser_call((HANDLE)h, 1, (void *)p, 0, 1);
    return heap_free_answer(heap_free_status<true>((void *)p));
}
static WINAPI TT_NOSP BOOL tt_HeapFree(HANDLE h, DWORD f, void *p)
{
    if (!p) return TRUE;
    lfh_slab *s = NULL;
    if (!(f & 1 /* HEAP_NO_SERIALIZE */)) h = NULL;   /* (it differs only while someone has the lock) */
    if (TT_64 || !h) {   /* (i386 has no register to keep h) */
        if (__builtin_expect((s = lfh_live_slab(p)) != NULL, 1)) {
            const xheap *xh = s->heap;
            lfh_tcache *tc;
            if (__builtin_expect(xh->is_process && !word_set(&xh->owner) && !heap_user_info_maybe(p)
                                 && (tc = lfh_tc_p) != NULL && lfh_claim(p), 1)) {
                __atomic_signal_fence(__ATOMIC_ACQ_REL);
                if (__builtin_expect(lfh_tc_push_claimed(tc, s->cls, p), 1)) return TRUE;
                p = (void *)((uintptr_t)p | 1u);
            }
        }
    }
    return (BOOL)TT_FAR_PICK(s, heap_free_slot, heap_free_full, h, p);
}
/* Outlined cold MS-ABI fallback for rare xheap/glibc/bad pointers so tt_HeapSize stays a 0-XMM-spill,
 * 0-stack-canary fast path with a single LFH heap_magic check. */
static WINAPI __attribute__((noinline, cold)) SIZE_T ms_heap_size_slow(const void *p, size_t w)
{
    if (xh_match_live(p, w)) return xh_user_size(p);
    heap_kind k = glibc_chunk(p, w);
    if (k == HEAP_GLIBC) return malloc_usable_size((void *)p);
    tt_set_last_error(heap_kind_error(k));
    return (SIZE_T)-1;
}
/* (the block says its heap: the size is right whichever heap handle comes with it, as the process heap's
 * functions have always taken private blocks) */
static WINAPI __attribute__((no_stack_protector)) SIZE_T tt_HeapSize(HANDLE h, DWORD f, const void *p)
{
    (void)h; (void)f;
    if (__builtin_expect(!p, 0)) return (SIZE_T)-1;
    size_t w;
    if (__builtin_expect((uintptr_t)p < 2 * sizeof(size_t) || !peek_inline((const size_t *)p - 1, &w), 0)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return (SIZE_T)-1;
    }
    if (__builtin_expect(((uintptr_t)p & 15) == 0 && w == heap_magic(p), 1))
        return ((const size_t *)p)[-2];
    return ms_heap_size_slow(p, w);
}
static WINAPI __attribute__((noinline, cold)) void *ms_heap_realloc_slow(HANDLE h, DWORD flags, void *p, SIZE_T n)
{
    if (__builtin_expect(flags & 1 /* HEAP_NO_SERIALIZE */, 0) && __builtin_expect(heap_noser_needed(h), 0))
        return heap_noser_call(h, flags, p, n, 2);
    if (!p) { tt_set_last_error(0); return NULL; }   /* Windows: NULL, no allocation, last error 0 (not realloc()) */
    bool zero = (flags & HEAP_ZERO_MEMORY) || tt_proton_heap_zero;
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) {
        heap_kind k = heap_classify(p);
        if (k == HEAP_BAD || k == HEAP_NOACCESS) { tt_set_last_error(heap_kind_error(k)); return NULL; }
        size_t old = k == HEAP_OURS ? ((const size_t *)p)[-2] : (k == HEAP_PRIVATE ? xh_user_size(p) : 0);
        /* a big block ends with its last page, however much lies behind it. Windows has 60h bytes (x86: 20h) before the block */
        const size_t before = TT_64 ? 0x60 : 0x20;
        if (k == HEAP_PRIVATE && n > old && (xh_chunk(p)->size & XH_VBLK) && (n + before - 1) / 0x1000 != (old + before - 1) / 0x1000) { heap_no_memory(h, flags); return NULL; }
        if (k == HEAP_PRIVATE) {
            int hdr_fault = 0;
            for (;;) {
                if (xh_resize_in_place(p, n, false, &hdr_fault)) { if (zero) heap_zero_grown(p, old, n); return p; }
                if (!hdr_fault) break;
                tt_raise_guest_fault(hdr_fault > 0);
                hdr_fault = 0;
            }
        } else {
            DWORD e = 0;
            if (heap_resize_in_place(p, n, false, zero, &e)) return p;
            if (e) { tt_set_last_error(e); return NULL; }
        }
        heap_no_memory(h, flags); return NULL;
    }
    DWORD e;
    void *q = heap_realloc_status(p, n, zero, &e);
    if (!q) { if (e) tt_set_last_error(e); else heap_no_memory(h, flags); }
    return q;
}
static WINAPI TT_NOSP void *tt_HeapReAlloc(HANDLE h, DWORD flags, void *p, SIZE_T n)
{
    size_t w;
    lfh_slab *s = NULL;
    if (__builtin_expect(!((flags & 1 /* HEAP_NO_SERIALIZE */) && heap_noser_needed(h)) &&
                         (uintptr_t)p >= 2 * sizeof(size_t) && peek_inline((const size_t *)p - 1, &w) &&
                         w == heap_magic(p) && lfh_valid_slot(p, &s) && !word_set(&s->heap->owner) &&
                         !heap_user_info_maybe(p), 1)) {
        size_t cap = s->cap;
        if (__builtin_expect(n <= cap && ((flags & HEAP_REALLOC_IN_PLACE_ONLY) || !(cap > 256 && n * 4 < cap)), 1)) {
            size_t old = ((size_t *)p)[-2];
            if (__builtin_expect(!(((flags & HEAP_ZERO_MEMORY) || tt_proton_heap_zero) && n > old), 1)) {
                ((size_t *)p)[-2] = n;
                return p;
            }
        }
    }
    return ms_heap_realloc_slow(h, flags, p, n);
}
/* HeapValidate: the whole heap (NULL), or one block of that heap: FALSE for anything that is not one,
 * unmapped addresses included (ERROR_NOACCESS), a block of another heap too (Windows checks the block
 * against the heap's segments; bug: any heap's block passed for every heap), and for a handle that is
 * no heap */
static BOOL heap_validate_sysv(HANDLE h, DWORD f, const void *p)
{
    (void)f; size_t w;
    xheap *x = xheap_lookup(h);
    if (!x) return FALSE;
    if (!p) {
        xh_held taken = xh_enter(x);
        xh_consolidate(x);
        bool ok = xh_check(x) && lfh_check(x);
        xh_leave(x, taken);
        return ok;
    }
    if ((uintptr_t)p < 2 * sizeof(size_t) || !tt_peek_word((const size_t *)p - 1, &w)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (((uintptr_t)p & (XALIGN - 1)) != 0) return FALSE;
    if (w == heap_magic(p)) {
        lfh_slab *s = NULL;
        size_t hw = 0;
        return __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE) && lfh_valid_slot(p, &s) && tt_peek_word((const size_t *)&s->heap, &hw) && hw == (size_t)(uintptr_t)x;
    }
    xheap *xh = NULL;
    if (xh_match_live(p, w, &xh)) return xh == x;
    return FALSE;
}
static WINAPI BOOL tt_HeapValidate(HANDLE h, DWORD f, const void *p)
{
    return heap_validate_sysv(h, f, p);
}
static WINAPI SIZE_T tt_HeapCompact(HANDLE h, DWORD f);
static WINAPI DWORD tt_GetProcessHeaps(DWORD n, HANDLE *hs);
/* HeapCompatibilityInformation (0): every Titania heap is a low-fragmentation heap already, so asking for LFH
 * succeeds (HeapQueryInformation says 2 from then on, 0 before as on Windows, whose LFH starts lazily) and the
 * standard heap (0) or lookaside lists (1) fail (STATUS_UNSUCCESSFUL); a HEAP_NO_SERIALIZE or fixed-size heap
 * cannot take LFH (ERROR_INVALID_PARAMETER).
 * HeapEnableTerminationOnCorruption (1): process-wide, the handle is ignored and it cannot be turned off.
 * HeapOptimizeResources (3): HEAP_OPTIMIZE_RESOURCES_INFORMATION { Version 1, Flags } (exactly 8 bytes) compacts
 * the heap, or the process heap for a NULL handle. Other classes: ignored, TRUE (Windows 10.0.26100) */
static bool g_heap_term_on_corrupt = TT_64 ? true : false;
static WINAPI TT_NOSP BOOL tt_HeapSetInformation(HANDLE h, int c, void *i, SIZE_T l)
{
    switch (c) {
    case 0: {
        if (l < sizeof(ULONG) || !i) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        xheap *x = xheap_lookup(h);
        if (!x) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        ULONG val = 0;
        NTSTATUS pst = 0;
        if (!tt_probe_read_val((const ULONG *)i, &val, &pst)) { tt_set_last_nt_error(pst); return FALSE; }
        /* the value is checked first: 0/1 fail with ERROR_GEN_FAILURE on a HEAP_NO_SERIALIZE heap too (Win11 26100) */
        if (val != 2) { tt_set_last_error(31 /* ERROR_GEN_FAILURE */); return FALSE; }
        if ((x->flags & 1 /* HEAP_NO_SERIALIZE */) || x->fixed || x->external_base) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        xheap_request_lfh(x);
        if (!heap_compat_set(h, 2u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        return TRUE;
    }
    case 1: __atomic_store_n(&g_heap_term_on_corrupt, true, __ATOMIC_RELAXED); return TRUE;
    case 3: {
        if (l != 8 || !i) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ULONG info[2] = {};
        NTSTATUS pst = 0;
        if (!tt_probe_read_range(i, sizeof(info), &pst)) { tt_set_last_nt_error(pst); return FALSE; }
        if (!tt_peek_copy(info, i, sizeof(info))) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return FALSE; }
        if (info[0] != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (h && !xheap_lookup(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        /* NULL: the process heap only; a private heap could be destroyed by another thread while it compacts */
        tt_HeapCompact(h ? h : (HANDLE)process_heap(), 0);
        return TRUE;
    }
    default: return TRUE;
    }
}
/* Largest free block of a heap (process heap or private heap); consolidates fast lists and drains
 * any returned thread-cache slots from LFH classes so empty slabs can be released. */
static WINAPI SIZE_T tt_HeapCompact(HANDLE h, DWORD f)
{
    (void)f;
    xheap *x = xheap_lookup(h);
    if (!x) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    size_t best = 0;
    lfh_state *lfh = __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE);
    xh_held taken = xh_enter(x);
    if (lfh) {
        if (lfh_tcache *tc = lfh_tc_have(x)) lfh_tc_flush(x, tc, true, true);
        lfh_slab *dead = NULL;
        for (lfh_class &c : lfh->cls)
            lfh_depot_drop(lfh, &c, &dead);
        if (dead) lfh_retire_slabs_ctx(x, dead, true, true);
    }
    xtb_drain(x);
    xh_consolidate(x);
    for (int b = xh_next_bin(x, 0); b >= 0; b = xh_next_bin(x, (unsigned)b + 1)) {
        for (xchunk *c = x->lbin->bins[b], *next = NULL; c; c = next) {
            size_t cm = 0, csz = 0;
            if (!xh_peek_csize(c, &cm, &csz) || !xh_peek_ptr(&xh_nextf(c), &next)) break;
            if (csz > best) best = csz;
        }
    }
    xh_leave(x, taken);
    lfh_reserve_drop(0);
    xh_kept_drop(0);
    return best > XHDR ? best - XHDR : 0;
}
void tt_heap_compact_process(void) { tt_HeapCompact((HANDLE)process_heap(), 0); }
/* the process heap, then the private heaps, oldest first; only when all fit (RtlGetProcessHeaps). Bug: one */
static WINAPI DWORD tt_GetProcessHeaps(DWORD n, HANDLE *hs)
{
    HANDLE ph = (HANDLE)process_heap();
    HANDLE stack_buf[64];
    HANDLE *dyn_raw = nullptr;
    HANDLE *buf = stack_buf;
    DWORD total = 0, copied = 0;
    pthread_mutex_lock(&heaps_lock);
    total = 1;
    for (xheap *x = heaps_first; x; x = x->next_heap) total++;
    if (hs && total <= n) {
        if (total > 64) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)total, sizeof(HANDLE), &bytes) ||
                !(dyn_raw = (HANDLE *)malloc(bytes))) {
                pthread_mutex_unlock(&heaps_lock);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
            buf = dyn_raw;
        }
        buf[copied++] = ph;
        for (xheap *x = heaps_first; x; x = x->next_heap) buf[copied++] = (HANDLE)x;
    }
    pthread_mutex_unlock(&heaps_lock);
    tt::Malloc<HANDLE> dyn_guard(dyn_raw);
    if (copied) {
        NTSTATUS pst = 0;
        size_t bytes = (size_t)copied * sizeof(HANDLE);
        if (!tt_probe_write_range(hs, bytes, &pst)) {
            tt_set_last_nt_error(pst);
            return 0;
        }
        if (!tt_poke_copy(hs, buf, bytes)) {
            tt_set_last_nt_error((NTSTATUS)0xC0000005);
            return 0;
        }
    }
    return total;
}
/* Snapshot of process heaps for ntdll!RtlQueryProcessHeapInformation / RtlQueryProcessDebugInformation. */
struct tt_heap_debug_info {
    void *base;
    DWORD flags;
    USHORT overhead;
    SIZE_T allocated;
    SIZE_T committed;
    ULONG entries;
};
static void collect_one_heap_info(xheap *x, tt_heap_debug_info *out)
{
    SIZE_T committed = x->seg0.size, allocated = 0;
    ULONG entries = 0;
    /* Never block on x->lock while holding heaps_lock (Review 114 R1: a HeapLock holder
     * calling HeapCreate acquires x->lock -> heaps_lock). */
    bool owned = __atomic_load_n(&x->owner, __ATOMIC_RELAXED) == pthread_self();
    pthread_mutex_t *l = owned ? &x->inner : &x->lock;
    if (pthread_mutex_trylock(l) == 0) {
        committed = 0;
        for (xseg *s = &x->seg0; s; s = s->next) {
            committed += s->size;
            for (xchunk *c = xh_first(s, x), *end = xh_fence(s, x); c < end; ) {
                size_t cm = 0, cs = 0;
                bool live = false;
                if (!xh_peek_csize(c, &cm, &cs) || cs < XHDR) break;
                if (xh_peek_live(c, &live) && live) {
                    allocated += cs - XHDR;
                    entries++;
                }
                c = (xchunk *)((uint8_t *)c + cs);
            }
        }
        if (lfh_state *lfh = __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE)) {
            if (pthread_mutex_trylock(&lfh->slabs_lock) == 0) {
                for (lfh_slab *s = lfh->slabs_head; s; s = s->next_all) {
                    size_t sw = 0;
                    if (!peek_inline(&s->sig, &sw)) break;
                    committed += LFH_SLAB_SIZE;
                    uint32_t ci = s->cls;
                    if (ci >= LFH_NCLASSES) continue;
                    lfh_class *c = &lfh->cls[ci];
                    if (pthread_mutex_trylock(&c->lock) == 0) {
                        uint32_t lim = s->bump <= s->capacity ? s->bump : s->capacity;
                        for (uint32_t i = 0; i < lim; i++) {
                            uint8_t *u = lfh_slot_user(s, i);
                            size_t mw = 0, sz = 0;
                            if (peek_inline((const size_t *)u - 1, &mw) && mw == heap_magic(u)) {
                                if (peek_inline((const size_t *)u - 2, &sz)) allocated += sz;
                                entries++;
                            }
                        }
                        pthread_mutex_unlock(&c->lock);
                    }
                }
                pthread_mutex_unlock(&lfh->slabs_lock);
            }
        }
        pthread_mutex_unlock(l);
    }
    *out = { (void *)x, x->flags, (USHORT)XHDR, allocated, committed, entries };
}
extern "C" ULONG tt_collect_process_heaps_info(tt_heap_debug_info *out, ULONG max_out)
{
    xheap *ph = process_heap();
    pthread_mutex_lock(&heaps_lock);
    ULONG total = 1;
    for (xheap *x = heaps_first; x; x = x->next_heap) total++;
    if (out && max_out > 0) {
        ULONG idx = 0;
        collect_one_heap_info(ph, &out[idx++]);
        for (xheap *x = heaps_first; x && idx < max_out; x = x->next_heap)
            collect_one_heap_info(x, &out[idx++]);
    }
    pthread_mutex_unlock(&heaps_lock);
    return total;
}
/* HeapLock: a heap's lock (process heap or private heap), held until HeapUnlock (nested on one thread);
 * the holder's own heap calls go through, other threads' wait. A HEAP_NO_SERIALIZE heap has no lock on Windows:
 * both calls succeed and hold nothing (bug: other threads' calls waited for a lock the program was told is not
 * there). */
static WINAPI __attribute__((noinline, cold)) BOOL heap_err_false(DWORD err)
{
    tt_set_last_error(err);
    return FALSE;
}
static WINAPI __attribute__((noinline)) BOOL heap_lock_slow(xheap *x)
{
    pthread_t me = tl_heap_self;
    if (__builtin_expect(!me, 0)) me = tl_heap_self = pthread_self();
    if (__atomic_load_n(&x->owner, __ATOMIC_RELAXED) == me) { x->locks++; return TRUE; }
    heap_noser_mb_init();
    tt_mutex_lock_plain(&x->lock);
    pthread_mutex_lock(&x->inner);
    __atomic_store_n(&x->owner, me, __ATOMIC_RELEASE);
    x->locks = 1;
    /* Drain any in-flight per-class LFH fast-path operations that started before owner was published. */
    if (lfh_state *lfh = __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE)) {
        for (unsigned ci = 0; ci < LFH_NCLASSES; ci++) {
            pthread_mutex_lock(&lfh->cls[ci].lock);
            pthread_mutex_unlock(&lfh->cls[ci].lock);
        }
        pthread_mutex_lock(&lfh->slabs_lock);   /* (lfh_retire_slabs_ctx) */
        pthread_mutex_unlock(&lfh->slabs_lock);
    }
    pthread_mutex_unlock(&x->inner);
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL heap_unlock_slow(xheap *x)
{
    pthread_mutex_lock(&x->inner);   /* a HEAP_NO_SERIALIZE call beside this HeapLock ends first */
    if (lfh_state *lfh = __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&lfh->slabs_lock);   /* lfh_retire_slabs_ctx sees either no owner or its slabs are seen here */
        __atomic_store_n(&x->owner, (pthread_t)0, __ATOMIC_RELEASE);
        bool kept = lfh->kept_empty;
        lfh->kept_empty = false;
        pthread_mutex_unlock(&lfh->slabs_lock);
        if (kept) lfh_drop_empty(x);
    } else __atomic_store_n(&x->owner, (pthread_t)0, __ATOMIC_RELEASE);
    xseg *dead_segs = x->dead_segs;
    if (dead_segs) x->dead_segs = NULL;
    lfh_slab *dead_lfh = x->dead_lfh_slabs;
    if (dead_lfh) x->dead_lfh_slabs = NULL;
    pthread_mutex_unlock(&x->inner);
    tt_mutex_unlock_plain(&x->lock);   /* from here on another thread may have the lock and destroy the heap: nothing of it is touched */
    if (__builtin_expect(dead_segs != NULL, 0)) xh_keep(dead_segs);
    if (__builtin_expect(dead_lfh != NULL, 0)) lfh_free_slabs(dead_lfh);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_HeapLock(HANDLE h)
{
    xheap *x = xheap_lookup(h);
    if (__builtin_expect(!x, 0)) return heap_err_false(ERROR_INVALID_HANDLE);
    if (x->flags & 1 /* HEAP_NO_SERIALIZE */) return TRUE;
    pthread_t o = __atomic_load_n(&x->owner, __ATOMIC_RELAXED);
    if (o && o == tl_heap_self) { x->locks++; return TRUE; }
    return heap_lock_slow(x);
}
static WINAPI TT_NOSP BOOL tt_HeapUnlock(HANDLE h)
{
    xheap *x = xheap_lookup(h);
    if (__builtin_expect(!x, 0)) return heap_err_false(ERROR_INVALID_HANDLE);
    if (x->flags & 1 /* HEAP_NO_SERIALIZE */) return TRUE;
    pthread_t o = __atomic_load_n(&x->owner, __ATOMIC_RELAXED);
    if (__builtin_expect(!o || o != tl_heap_self, 0)) return heap_err_false(ERROR_NOT_OWNER);
    if (--x->locks) return TRUE;
    return heap_unlock_slow(x);
}
/* HeapWalk: a heap's backend segments (PROCESS_HEAP_REGION + busy/free blocks) and LFH slabs
 * (PROCESS_HEAP_REGION + bumped slots), in order; then ERROR_NO_MORE_ITEMS. */
struct PROCESS_HEAP_ENTRY_ {
    void *lpData; DWORD cbData; BYTE cbOverhead, iRegionIndex; WORD wFlags;
    union { struct { HANDLE hMem; DWORD dwReserved[3]; } Block; struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region; };
};
#define PROCESS_HEAP_REGION_ 1
#define PROCESS_HEAP_UNCOMMITTED_RANGE_ 2
#define PROCESS_HEAP_ENTRY_BUSY_ 4
static void xh_walk_region(xheap *h, xseg *s, BYTE idx, PROCESS_HEAP_ENTRY_ *e);
static void lfh_walk_region(lfh_slab *s, BYTE idx, PROCESS_HEAP_ENTRY_ *e);
static void xh_walk_vblk(xheap *h, xseg *s, PROCESS_HEAP_ENTRY_ *e)
{
    xchunk *c = xh_first(s, h);
    uint8_t *p = (uint8_t *)c + XHDR;
    size_t n = 0;
    if (!xh_peek_user_size(p, &n)) n = s->size > XVBLK_OFF + XHDR + XFENCE ? s->size - XVBLK_OFF - XHDR - XFENCE : 0;
    e->lpData = p; e->cbData = (DWORD)n; e->cbOverhead = 0; e->iRegionIndex = 64;
    e->wFlags = PROCESS_HEAP_ENTRY_BUSY_;
    e->Block.hMem = NULL; e->Block.dwReserved[0] = e->Block.dwReserved[1] = e->Block.dwReserved[2] = 0;
}
static void xh_walk_next_seg(xheap *h, xseg *next, BYTE next_idx, PROCESS_HEAP_ENTRY_ *local, DWORD *err, bool *is_lfh)
{
    if (next) {
        if (xh_seg_is_vblk(next, h)) xh_walk_vblk(h, next, local);
        else xh_walk_region(h, next, next_idx, local);
        h->walk_seg = next;
        h->walk_seg_idx = next_idx;
        if (is_lfh) *is_lfh = false;
    } else if (lfh_state *lfh = __atomic_load_n(&h->lfh, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&lfh->slabs_lock);
        lfh->walk_slab = NULL;
        lfh->walk_ptr = NULL;
        if (lfh->slabs_head) {
            size_t sw = 0;
            if (!peek_inline(&lfh->slabs_head->sig, &sw)) *err = ERROR_NOACCESS;
            else {
                lfh_walk_region(lfh->slabs_head, next_idx, local);
                if (is_lfh) *is_lfh = true;
            }
        } else *err = ERROR_NO_MORE_ITEMS;
        pthread_mutex_unlock(&lfh->slabs_lock);
    } else *err = ERROR_NO_MORE_ITEMS;
}
static void xh_walk_region(xheap *h, xseg *s, BYTE idx, PROCESS_HEAP_ENTRY_ *e)
{
    uint8_t *base = xh_seg_base(s, h);
    xchunk *c = xh_first(s, h);
    e->lpData = base; e->cbData = (DWORD)((uint8_t *)c + XHDR - 2 * sizeof(void *) - base); e->cbOverhead = 0; e->iRegionIndex = idx;
    e->wFlags = PROCESS_HEAP_REGION_;
    e->Region.dwCommittedSize = (DWORD)s->size; e->Region.dwUnCommittedSize = (DWORD)(s->reserved > s->size ? s->reserved - s->size : 0);
    e->Region.lpFirstBlock = (uint8_t *)c + XHDR; e->Region.lpLastBlock = base + s->reserved;
}
static void xh_walk_block(xheap *h, xseg *seg, xchunk *c, BYTE idx, PROCESS_HEAP_ENTRY_ *e)
{
    uint8_t *p = (uint8_t *)c + XHDR;
    size_t cm = 0, csz = 0;
    bool busy = false;
    if (!xh_peek_csize(c, &cm, &csz) || !xh_peek_live(c, &busy)) {
        csz = (uintptr_t)xh_fence(seg, h) > (uintptr_t)c ? (uintptr_t)xh_fence(seg, h) - (uintptr_t)c : XHDR;
        busy = true;
    }
    if (busy) {
        size_t n = 0;
        if (!xh_peek_user_size(p, &n)) n = csz > XHDR ? csz - XHDR : 0;
        e->lpData = p;
        e->cbData = (DWORD)n;
        e->cbOverhead = (BYTE)(csz > n ? (csz - n > 255 ? 255 : csz - n) : 0);
        e->wFlags = PROCESS_HEAP_ENTRY_BUSY_;
    } else {
        const size_t free_ovh = 4 * sizeof(void *);
        uint8_t *fp = (uint8_t *)c + XFREE_HDR;
        size_t avail = csz > free_ovh ? csz - free_ovh : 0;
        if ((uint8_t *)c + csz == (uint8_t *)xh_fence(seg, h) && seg->reserved > seg->size) {
            uint8_t *end = xh_seg_base(seg, h) + seg->size;
            avail = end > fp + 2 * free_ovh ? (size_t)(end - fp - 2 * free_ovh) : 0;
        }
        e->lpData = fp;
        e->cbData = (DWORD)avail;
        e->cbOverhead = (BYTE)free_ovh;
        e->wFlags = 0;
    }
    e->iRegionIndex = idx;
    memset(&e->Block, 0, sizeof e->Block);
}
static void lfh_walk_region(lfh_slab *s, BYTE idx, PROCESS_HEAP_ENTRY_ *e)
{
    e->lpData = s;
    e->cbData = (DWORD)LFH_SLAB_HDR;
    e->cbOverhead = 0;
    e->iRegionIndex = idx;
    e->wFlags = PROCESS_HEAP_REGION_;
    e->Region.dwCommittedSize = (DWORD)LFH_SLAB_SIZE;
    e->Region.dwUnCommittedSize = 0;
    e->Region.lpFirstBlock = lfh_slot_user(s, 0);
    e->Region.lpLastBlock = (uint8_t *)s + LFH_SLAB_HDR + (size_t)s->capacity * s->stride;
}
static inline uint32_t lfh_walk_limit(const xheap *h, const lfh_slab *s, uint32_t *bump_out)
{
    uint32_t bump = __atomic_load_n(&s->bump, __ATOMIC_ACQUIRE);
    if (bump > s->capacity) bump = s->capacity;
    *bump_out = bump;
    return !h->is_process
        ? (bump > 32u ? bump : (s->capacity < 32u ? s->capacity : 32u))
        : bump;
}
static void lfh_walk_slot(const xheap *h, lfh_slab *s, uint32_t slot_idx, uint32_t bump, uint32_t walk_n, BYTE reg_idx, PROCESS_HEAP_ENTRY_ *e)
{
    uint8_t *p = lfh_slot_user(s, slot_idx);
    if (slot_idx + 1 < walk_n) __builtin_prefetch(p + s->stride - LFH_SLOT_HDR, 0, 1);
    size_t magic = 0, n = s->cap;
    bool busy = slot_idx < bump && peek_inline((const size_t *)p - 1, &magic) && magic == heap_magic(p);
    if (busy && !peek_inline((const size_t *)p - 2, &n)) n = s->cap;
    if (!h->is_process) {
        size_t walk_sz = TT_64 ? (size_t)s->cap : (size_t)s->cap + 8;
        size_t hdr_ov = 2 * sizeof(void *);
        if (busy) {
            size_t ov = walk_sz > n ? walk_sz - n : 0;
            e->cbData = (DWORD)n;
            e->cbOverhead = (BYTE)(ov > 255 ? 255 : ov);
        } else {
            e->cbData = (DWORD)(walk_sz > hdr_ov ? walk_sz - hdr_ov : walk_sz);
            e->cbOverhead = (BYTE)hdr_ov;
        }
    } else {
        size_t ov = s->stride > n ? s->stride - n : 0;
        e->cbData = (DWORD)n;
        e->cbOverhead = (BYTE)(ov > 255 ? 255 : ov);
    }
    e->lpData = p;
    e->iRegionIndex = reg_idx;
    e->wFlags = busy ? PROCESS_HEAP_ENTRY_BUSY_ : 0;
    memset(&e->Block, 0, sizeof e->Block);
}
static WINAPI BOOL heap_walk_impl(HANDLE heap, PROCESS_HEAP_ENTRY_ *e, bool *is_lfh_out)
{
    if (is_lfh_out) *is_lfh_out = false;
    xheap *h = xheap_lookup(heap);
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    PROCESS_HEAP_ENTRY_ local;
    memcpy(&local, e, sizeof local);
    xh_held taken = xh_enter(h);
    DWORD err = 0;
    BYTE idx = 0;
    bool is_lfh = false;
    if (!local.lpData) {
        /* Drain calling thread's xheap cache directly under h->lock so freshly freed blocks coalesce cleanly. */
        if (xh_tcache *t = xtc_for(h); t && t->total) {
            for (int i = 0; i < XTC_CLASSES; i++) {
                for (xchunk *c = t->bin[i], *n = NULL; c; c = n) {
                    if (!xh_peek_ptr(&xh_fast_next(c), &n)) break;
                    if (xh_clear_inuse_for_release(c)) xh_release(h, c);
                }
                t->bin[i] = NULL; t->n[i] = 0;
            }
            t->total = 0;
            t->seq++;
        }
        xtb_drain(h);
        if (lfh_tcache *tc = lfh_tc_have(h)) lfh_tc_flush(h, tc, false, true);   /* its never-used slots are no blocks */
        if (lfh_state *lfh = __atomic_load_n(&h->lfh, __ATOMIC_ACQUIRE)) {
            if (taken != XH_LOCK) {
                lfh->walk_slab = NULL;
                lfh->walk_ptr = NULL;
            } else {
                pthread_mutex_lock(&lfh->slabs_lock);
                lfh->walk_slab = NULL;
                lfh->walk_ptr = NULL;
                pthread_mutex_unlock(&lfh->slabs_lock);
            }
        }
        xh_consolidate(h);
        xh_walk_region(h, &h->seg0, 0, &local);
        h->walk_seg = &h->seg0;
        h->walk_seg_idx = 0;
    } else {
        lfh_state *lfh = __atomic_load_n(&h->lfh, __ATOMIC_ACQUIRE);
        /* O(1) sequential LFH cursor fast path under HeapLock (taken != XH_LOCK pins all live slabs:
         * lfh_retire_slabs_ctx(compact=false) skips retirement while h->owner != 0, and compact=true /
         * HeapUnlock / HeapDestroy serialize on h->inner / owner_in). Skips slabs_lock, c->lock, slab_set hash
         * lookup, xh_seg_match_cached, and 64-bit divisions for every in-slab step. */
        if (lfh && taken != XH_LOCK && !(local.wFlags & PROCESS_HEAP_REGION_)
            && lfh->walk_slab && local.lpData == lfh->walk_ptr) {
            lfh_slab *s = lfh->walk_slab;
            size_t sw = 0;
            if (!peek_inline(&s->sig, &sw)) {
                lfh->walk_slab = NULL;
                lfh->walk_ptr = NULL;
                xh_leave(h, taken);
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            uint32_t next_slot = lfh->walk_slot + 1;
            uint32_t bump = 0, walk_n = lfh_walk_limit(h, s, &bump);
            if (next_slot < walk_n) {
                lfh_walk_slot(h, s, next_slot, bump, walk_n, local.iRegionIndex, &local);
                lfh->walk_slot = next_slot;
                lfh->walk_ptr = local.lpData;
                xh_leave(h, taken);
                memcpy(e, &local, sizeof local);
                if (is_lfh_out) *is_lfh_out = true;
                return TRUE;
            }
        }
        xseg *seg = xh_seg_match_cached(h, local.lpData, &idx);
        lfh_slab *s = NULL;
        bool cursor_hit = false;
        if (!seg && lfh) {
            pthread_mutex_lock(&lfh->slabs_lock);
            if (!(local.wFlags & PROCESS_HEAP_REGION_) && lfh->walk_slab && local.lpData == lfh->walk_ptr) {
                s = lfh->walk_slab;
                cursor_hit = true;
            } else {
                lfh_slab *cand = lfh_slab_of(local.lpData);
                if (cand && lfh_slab_set_contains(lfh, cand)) s = cand;
                else pthread_mutex_unlock(&lfh->slabs_lock);
            }
        }
        if (!seg && !s) seg = xh_seg_of_idx(h, local.lpData, &idx);
        if (s) {
            size_t sw = 0;
            if (!peek_inline(&s->sig, &sw)) {
                lfh->walk_slab = NULL;
                lfh->walk_ptr = NULL;
                err = ERROR_NOACCESS;
            } else if (s->cls >= LFH_NCLASSES || s->stride < LFH_SLOT_HDR) {
                err = ERROR_INVALID_PARAMETER;
            } else if (!h->is_process && (local.wFlags & PROCESS_HEAP_REGION_)) {
                /* Private LFH heap: slots were already walked before seg0 uncommitted; advance through trailing LFH regions. */
                lfh->walk_slab = NULL;
                lfh->walk_ptr = NULL;
                BYTE reg_idx = local.iRegionIndex;
                lfh_slab *nxt = s->next_all;
                if (nxt) {
                    size_t nsw = 0;
                    if (!peek_inline(&nxt->sig, &nsw)) err = ERROR_NOACCESS;
                    else { lfh_walk_region(nxt, (BYTE)(reg_idx + 1), &local); is_lfh = true; }
                } else err = ERROR_NO_MORE_ITEMS;
            } else {
                uint32_t next_slot = 0;
                if (cursor_hit) {
                    next_slot = lfh->walk_slot + 1;
                } else if (!(local.wFlags & PROCESS_HEAP_REGION_)) {
                    uintptr_t start = (uintptr_t)s + LFH_SLAB_HDR + LFH_SLOT_HDR;
                    if ((uintptr_t)local.lpData < start) err = ERROR_INVALID_PARAMETER;
                    else {
                        uintptr_t off = (uintptr_t)local.lpData - start;
                        if (off % s->stride != 0 || (off / s->stride) >= s->capacity) err = ERROR_INVALID_PARAMETER;
                        else next_slot = (uint32_t)(off / s->stride) + 1;
                    }
                }
                if (!err) {
                    BYTE reg_idx = local.iRegionIndex;
                    uint32_t bump = 0, walk_n = lfh_walk_limit(h, s, &bump);
                    if (next_slot < walk_n) {
                        lfh_walk_slot(h, s, next_slot, bump, walk_n, reg_idx, &local);
                        lfh->walk_slab = s;
                        lfh->walk_slot = next_slot;
                        lfh->walk_ptr = local.lpData;
                        is_lfh = true;
                    } else if (!h->is_process) {
                        lfh_slab *nxt = s->next_all;
                        if (nxt) {
                            size_t nsw = 0;
                            if (!peek_inline(&nxt->sig, &nsw)) {
                                lfh->walk_slab = NULL;
                                lfh->walk_ptr = NULL;
                                err = ERROR_NOACCESS;
                            } else {
                                uint32_t nbump = 0, nwalk_n = lfh_walk_limit(h, nxt, &nbump);
                                lfh_walk_slot(h, nxt, 0, nbump, nwalk_n, reg_idx, &local);
                                lfh->walk_slab = nxt;
                                lfh->walk_slot = 0;
                                lfh->walk_ptr = local.lpData;
                                is_lfh = true;
                            }
                        } else {
                            lfh->walk_slab = NULL;
                            lfh->walk_ptr = NULL;
                            if (h->seg0.reserved > h->seg0.size) {
                                local.lpData = xh_seg_base(&h->seg0, h) + h->seg0.size;
                                local.cbData = (DWORD)(h->seg0.reserved - h->seg0.size);
                                local.cbOverhead = 0;
                                local.iRegionIndex = 0;
                                local.wFlags = PROCESS_HEAP_UNCOMMITTED_RANGE_;
                                memset(&local.Region, 0, sizeof local.Region);
                            } else if (h->seg0.next) {
                                xh_walk_next_seg(h, h->seg0.next, 1, &local, &err, &is_lfh);
                            } else if (lfh->slabs_head) {
                                size_t hsw = 0;
                                if (!peek_inline(&lfh->slabs_head->sig, &hsw)) err = ERROR_NOACCESS;
                                else { lfh_walk_region(lfh->slabs_head, 1, &local); is_lfh = true; }
                            } else err = ERROR_NO_MORE_ITEMS;
                        }
                    } else {
                        lfh->walk_slab = NULL;
                        lfh->walk_ptr = NULL;
                        lfh_slab *nxt = s->next_all;
                        if (nxt) {
                            size_t nsw = 0;
                            if (!peek_inline(&nxt->sig, &nsw)) err = ERROR_NOACCESS;
                            else { lfh_walk_region(nxt, (BYTE)(reg_idx + 1), &local); is_lfh = true; }
                        } else err = ERROR_NO_MORE_ITEMS;
                    }
                }
            }
            pthread_mutex_unlock(&lfh->slabs_lock);
        } else if (seg) {
            if (xh_seg_is_vblk(seg, h)) {
                xchunk *c = xh_first(seg, h);
                if (local.lpData != (uint8_t *)c + XHDR) err = ERROR_INVALID_PARAMETER;
                else xh_walk_next_seg(h, seg->next, (BYTE)(idx + 1), &local, &err, &is_lfh);
            } else {
                xchunk *c = NULL;
                bool after_uncommitted = (local.wFlags & PROCESS_HEAP_UNCOMMITTED_RANGE_) != 0;
                if (after_uncommitted) {
                    c = xh_fence(seg, h);
                } else if (local.wFlags & PROCESS_HEAP_REGION_) {
                    c = xh_first(seg, h);
                } else {
                    size_t hdr_off = (local.wFlags & PROCESS_HEAP_ENTRY_BUSY_) ? XHDR : XFREE_HDR;
                    if ((uintptr_t)local.lpData < (uintptr_t)xh_first(seg, h) + hdr_off
                        || (uintptr_t)local.lpData > (uintptr_t)xh_fence(seg, h) - XMIN + hdr_off
                        || ((uintptr_t)local.lpData & (XALIGN - 1))) {
                        err = ERROR_INVALID_PARAMETER;
                    } else {
                        xchunk *cur = (xchunk *)((uint8_t *)local.lpData - hdr_off);
                        size_t curm = 0, cursz = 0;
                        if (!xh_peek_csize(cur, &curm, &cursz) || (curm & (XH_INUSE | XH_VBLK)) == (XH_INUSE | XH_VBLK)) {
                            err = ERROR_INVALID_PARAMETER;
                        } else {
                            c = (xchunk *)((uint8_t *)cur + cursz);
                            if (c <= cur || c > xh_fence(seg, h)) err = ERROR_INVALID_PARAMETER;
                        }
                    }
                }
                if (!err) {
                    if (c != xh_fence(seg, h)) xh_walk_block(h, seg, c, idx, &local);
                    else if (!after_uncommitted && seg == &h->seg0 && !h->is_process && lfh) {
                        pthread_mutex_lock(&lfh->slabs_lock);
                        lfh_slab *first_s = lfh->slabs_head;
                        if (first_s) {
                            size_t fsw = 0;
                            if (!peek_inline(&first_s->sig, &fsw)) {
                                lfh->walk_slab = NULL;
                                lfh->walk_ptr = NULL;
                                err = ERROR_NOACCESS;
                            } else {
                                uint32_t fbump = 0, fwalk_n = lfh_walk_limit(h, first_s, &fbump);
                                lfh_walk_slot(h, first_s, 0, fbump, fwalk_n, idx, &local);
                                lfh->walk_slab = first_s;
                                lfh->walk_slot = 0;
                                lfh->walk_ptr = local.lpData;
                                is_lfh = true;
                            }
                        }
                        pthread_mutex_unlock(&lfh->slabs_lock);
                        if (!first_s) {
                            if (seg->reserved > seg->size) {
                                local.lpData = xh_seg_base(seg, h) + seg->size;
                                local.cbData = (DWORD)(seg->reserved - seg->size);
                                local.cbOverhead = 0;
                                local.iRegionIndex = idx;
                                local.wFlags = PROCESS_HEAP_UNCOMMITTED_RANGE_;
                                memset(&local.Region, 0, sizeof local.Region);
                            } else xh_walk_next_seg(h, seg->next, (BYTE)(idx + 1), &local, &err, &is_lfh);
                        }
                    } else if (!after_uncommitted && seg->reserved > seg->size) {
                        local.lpData = xh_seg_base(seg, h) + seg->size;
                        local.cbData = (DWORD)(seg->reserved - seg->size);
                        local.cbOverhead = 0;
                        local.iRegionIndex = idx;
                        local.wFlags = PROCESS_HEAP_UNCOMMITTED_RANGE_;
                        memset(&local.Region, 0, sizeof local.Region);
                    } else xh_walk_next_seg(h, seg->next, (BYTE)(idx + 1), &local, &err, &is_lfh);
                }
            }
        } else err = ERROR_INVALID_PARAMETER;
    }
    xh_leave(h, taken);
    if (err) { tt_set_last_error(err); return FALSE; }
    memcpy(e, &local, sizeof local);
    if (is_lfh_out) *is_lfh_out = is_lfh;
    return TRUE;
}
static WINAPI BOOL tt_HeapWalk(HANDLE heap, PROCESS_HEAP_ENTRY_ *e)
{
    if (!e) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(e, sizeof(*e), &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return heap_walk_impl(heap, e, NULL);
}
extern "C" BOOL tt_heap_walk_internal(HANDLE heap, void *e)
{
    return heap_walk_impl(heap, (PROCESS_HEAP_ENTRY_ *)e, NULL);
}
extern "C" BOOL tt_heap_summary_internal(HANDLE heap, SIZE_T *allocated_out, SIZE_T *committed_out, SIZE_T *reserved_out)
{
    xheap *h = xheap_lookup(heap);
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    SIZE_T allocated = 0, committed = 0, reserved = 0;
    xh_held taken = xh_enter(h);
    if (xh_tcache *t = xtc_for(h); t && t->total) {
        for (int i = 0; i < XTC_CLASSES; i++) {
            for (xchunk *c = t->bin[i], *n = NULL; c; c = n) {
                if (!xh_peek_ptr(&xh_fast_next(c), &n)) break;
                if (xh_clear_inuse_for_release(c)) xh_release(h, c);
            }
            t->bin[i] = NULL; t->n[i] = 0;
        }
        t->total = 0;
        t->seq++;
    }
    xtb_drain(h);
    if (lfh_tcache *tc = lfh_tc_have(h)) lfh_tc_flush(h, tc, false, true);
    xh_consolidate(h);
    for (xseg *s = &h->seg0; s; s = s->next) {
        if (xh_seg_is_vblk(s, h)) {
            xchunk *c = xh_first(s, h);
            uint8_t *p = (uint8_t *)c + XHDR;
            size_t n = 0;
            if (!xh_peek_user_size(p, &n)) n = s->size > XVBLK_OFF + XHDR + XFENCE ? s->size - XVBLK_OFF - XHDR - XFENCE : 0;
            allocated += (SIZE_T)n;
            continue;
        }
        committed += (SIZE_T)s->size;
        SIZE_T uncomm = s->reserved > s->size ? (SIZE_T)(s->reserved - s->size) : 0;
        reserved += (SIZE_T)s->size + uncomm;
        for (xchunk *c = xh_first(s, h), *end = xh_fence(s, h); c < end; ) {
            size_t cm = 0, csz = 0;
            bool busy = false;
            if (!xh_peek_csize(c, &cm, &csz) || csz < XHDR) break;
            if (xh_peek_live(c, &busy) && busy) {
                uint8_t *p = (uint8_t *)c + XHDR;
                size_t n = 0;
                if (!xh_peek_user_size(p, &n)) n = csz > XHDR ? csz - XHDR : 0;
                allocated += (SIZE_T)n;
            }
            c = (xchunk *)((uint8_t *)c + csz);
        }
    }
    if (lfh_state *lfh = __atomic_load_n(&h->lfh, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&lfh->slabs_lock);
        for (lfh_slab *s = lfh->slabs_head; s; s = s->next_all) {
            size_t sw = 0;
            if (!peek_inline(&s->sig, &sw)) break;
            committed += (SIZE_T)LFH_SLAB_SIZE;
            reserved += (SIZE_T)LFH_SLAB_SIZE;
            uint32_t bump = 0;
            (void)lfh_walk_limit(h, s, &bump);
            for (uint32_t i = 0; i < bump; i++) {
                uint8_t *p = lfh_slot_user(s, i);
                size_t magic = 0, n = s->cap;
                if (peek_inline((const size_t *)p - 1, &magic) && magic == heap_magic(p)) {
                    if (!peek_inline((const size_t *)p - 2, &n)) n = s->cap;
                    allocated += (SIZE_T)n;
                }
            }
        }
        pthread_mutex_unlock(&lfh->slabs_lock);
    }
    xh_leave(h, taken);
    if (allocated_out) *allocated_out = allocated;
    if (committed_out) *committed_out = committed;
    if (reserved_out) *reserved_out = reserved;
    return TRUE;
}

/* ---- ntdll Rtl* heap exports ---- */
struct rtl_heap_entry_ {
    void *lpData;
    SIZE_T cbData;
    BYTE cbOverhead, iRegionIndex;
    WORD wFlags;
    union {
        struct { HANDLE hMem; DWORD dwReserved[3]; } Block;
        struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region;
    };
};
struct heap_user_info_ { HANDLE heap; void *val; ULONG flags; bool has_inline; size_t inline_off; };
static pthread_mutex_t g_heap_meta_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HANDLE, ULONG> g_heap_compat;
static std::unordered_map<const void *, heap_user_info_> g_heap_user_info;

static inline void heap_ui_bloom_inc_bit(heap_ui_bloom_tab *t, uint32_t *counts, uintptr_t h)
{
    if (++counts[h] == 1u) {
        size_t wi = (size_t)(h / HEAP_UI_BLOOM_WORD_BITS);
        uintptr_t bit = (uintptr_t)1u << (h & (HEAP_UI_BLOOM_WORD_BITS - 1u));
        uintptr_t cur = __atomic_load_n(&t->words[wi], __ATOMIC_RELAXED);
        __atomic_store_n(&t->words[wi], cur | bit, __ATOMIC_RELEASE);
    }
}
static inline void heap_ui_bloom_dec_bit(heap_ui_bloom_tab *t, uint32_t *counts, uintptr_t h)
{
    if (counts[h] && --counts[h] == 0u) {
        size_t wi = (size_t)(h / HEAP_UI_BLOOM_WORD_BITS);
        uintptr_t bit = (uintptr_t)1u << (h & (HEAP_UI_BLOOM_WORD_BITS - 1u));
        uintptr_t cur = __atomic_load_n(&t->words[wi], __ATOMIC_RELAXED);
        __atomic_store_n(&t->words[wi], cur & ~bit, __ATOMIC_RELEASE);
    }
}
static bool heap_user_info_bloom_grow_locked(size_t target_entries)
{
    size_t nbits = g_heap_ui_bloom_bits ? g_heap_ui_bloom_bits : HEAP_UI_BLOOM_INIT_BITS;
    while (target_entries * 16u > nbits && nbits <= (SIZE_MAX >> 2)) nbits <<= 1;
    size_t nwords = nbits / HEAP_UI_BLOOM_WORD_BITS;
    size_t wbytes = 0, tbytes = 0, cbytes = 0;
    if (!tt::checked_mul(nwords, sizeof(uintptr_t), &wbytes) ||
        !tt::checked_add(sizeof(heap_ui_bloom_tab), wbytes, &tbytes) ||
        !tt::checked_mul(nbits, sizeof(uint32_t), &cbytes))
        return false;
    heap_ui_bloom_tab *nt = (heap_ui_bloom_tab *)calloc(1, tbytes);
    if (!nt) return false;
    uint32_t *nc = (uint32_t *)calloc(1, cbytes);
    if (!nc) { free(nt); return false; }
    uintptr_t mask = (uintptr_t)(nbits - 1u);
    nt->mask = mask;
    for (const auto &kv : g_heap_user_info) {
        uintptr_t h1 = heap_user_info_hash1(kv.first) & mask;
        uintptr_t h2 = heap_user_info_hash2(kv.first) & mask;
        nc[h1]++;
        nt->words[h1 / HEAP_UI_BLOOM_WORD_BITS] |= (uintptr_t)1u << (h1 & (HEAP_UI_BLOOM_WORD_BITS - 1u));
        nc[h2]++;
        nt->words[h2 / HEAP_UI_BLOOM_WORD_BITS] |= (uintptr_t)1u << (h2 & (HEAP_UI_BLOOM_WORD_BITS - 1u));
    }
    nt->prev = g_heap_ui_bloom_tab;
    free(g_heap_ui_bloom_counts);
    g_heap_ui_bloom_counts = nc;
    g_heap_ui_bloom_bits = nbits;
    __atomic_store_n(&g_heap_ui_bloom_tab, nt, __ATOMIC_RELEASE);
    return true;
}
/* Must be called ONLY when p was newly inserted into g_heap_user_info (maintains exact counting-bloom counts).
 * Returns true if the bloom was rebuilt from g_heap_user_info (so already-erased keys are already absent). */
static bool heap_user_info_bloom_add_locked(const void *p)
{
    size_t sz = g_heap_user_info.size();
    if (!g_heap_ui_bloom_tab || sz * 16u > g_heap_ui_bloom_bits) {
        if (heap_user_info_bloom_grow_locked(sz)) {
            __atomic_store_n(&g_heap_user_info_count, sz, __ATOMIC_RELEASE);
            return true;
        }
        /* OOM growing bloom: if an existing tab exists, update it; if none exists, readers conservatively check map. */
    }
    if (heap_ui_bloom_tab *t = g_heap_ui_bloom_tab) {
        uintptr_t mask = t->mask;
        heap_ui_bloom_inc_bit(t, g_heap_ui_bloom_counts, heap_user_info_hash1(p) & mask);
        heap_ui_bloom_inc_bit(t, g_heap_ui_bloom_counts, heap_user_info_hash2(p) & mask);
    }
    __atomic_store_n(&g_heap_user_info_count, sz, __ATOMIC_RELEASE);
    return false;
}
/* O(1) counting-bloom delete (zero rebuild). Caller already erased p from g_heap_user_info. */
static void heap_user_info_bloom_del_locked(const void *p)
{
    size_t sz = g_heap_user_info.size();
    if (!sz) __atomic_store_n(&g_heap_user_info_count, (size_t)0, __ATOMIC_RELEASE);
    if (heap_ui_bloom_tab *t = g_heap_ui_bloom_tab) {
        uintptr_t mask = t->mask;
        heap_ui_bloom_dec_bit(t, g_heap_ui_bloom_counts, heap_user_info_hash1(p) & mask);
        heap_ui_bloom_dec_bit(t, g_heap_ui_bloom_counts, heap_user_info_hash2(p) & mask);
    }
    if (sz) __atomic_store_n(&g_heap_user_info_count, sz, __ATOMIC_RELEASE);
}

static WINAPI __attribute__((noinline, cold)) void *heap_alloc_user_info(HANDLE h, DWORD flags, SIZE_T n)
{
    bool zero = (flags & HEAP_ZERO_MEMORY) || tt_proton_heap_zero;
    bool add_ui = (flags & 0x100u /* HEAP_ADD_USER_INFO */) != 0;
    bool has_user_flags = (flags & 0xF00u) != 0;
    xheap *x = xheap_lookup(h);
    if (!x) x = process_heap();
    if (!x) return NULL;
    size_t tail_sz = (x->flags & 0x20u /* HEAP_TAIL_CHECKING_ENABLED */) ? 2 * sizeof(void *) : 0;
    /* Debug alloc flags (TAIL/FREE_CHECKING) add 8B header padding on x64 (matching Win11 extra_size = 16). */
    size_t dbg_pad = (!add_ui && (flags & 0x60u) && TT_64) ? 8 : 0;
    size_t extra = add_ui ? tail_sz + 2 * sizeof(void *) : dbg_pad;
    if (extra && n > (size_t)-1 / 4 - extra) { heap_no_memory(h, flags); return NULL; }
    size_t alloc_n = n + extra;
    void *p = (x == __atomic_load_n(&g_process_heap, __ATOMIC_ACQUIRE))
        ? (alloc_n <= LFH_MAX_SIZE ? lfh_alloc_process(x, alloc_n, zero) : xh_alloc(x, alloc_n, zero))
        : heap_alloc_other_sysv((HANDLE)x, alloc_n, zero);
    if (!p) { heap_no_memory(h, flags); return NULL; }
    if (extra) {
        if (((const size_t *)p)[-1] == heap_magic(p)) ((size_t *)p)[-2] = n;
        else xh_set_user_size(p, n);
        if (add_ui) memset((uint8_t *)p + n + tail_sz, 0, 2 * sizeof(void *));
    }
    if (!has_user_flags) return p;
    bool inserted = false;
    pthread_mutex_lock(&g_heap_meta_lock);
    auto ui_it = g_heap_user_info.find(p);
    if (ui_it != g_heap_user_info.end()) {
        ui_it->second = heap_user_info_{ h, NULL, flags & 0xE00u, add_ui, n + tail_sz };
        inserted = true;
    } else if (tt::try_hash_insert_probe(g_heap_user_info)) {
        g_heap_user_info.emplace(p, heap_user_info_{ h, NULL, flags & 0xE00u, add_ui, n + tail_sz });
        heap_user_info_bloom_add_locked(p);
        inserted = true;
    }
    pthread_mutex_unlock(&g_heap_meta_lock);
    if (!inserted) {
        tt_HeapFree(h, flags & 1u, p);
        heap_no_memory(h, flags);
        return NULL;
    }
    return p;
}

static WINAPI void __attribute__((noinline, cold)) heap_user_info_erase(const void *p)
{
    pthread_mutex_lock(&g_heap_meta_lock);
    if (g_heap_user_info.erase(p)) heap_user_info_bloom_del_locked(p);
    pthread_mutex_unlock(&g_heap_meta_lock);
}

static WINAPI __attribute__((noinline, cold)) bool heap_user_info_get_val_slow(const void *p, void **out_val, ULONG *out_flags)
{
    bool found = false;
    heap_user_info_ info = {};
    pthread_mutex_lock(&g_heap_meta_lock);
    auto it = g_heap_user_info.find(p);
    if (it != g_heap_user_info.end()) {
        info = it->second;
        found = true;
    }
    pthread_mutex_unlock(&g_heap_meta_lock);
    if (found) {
        if (info.has_inline) {
            void *live = NULL;
            NTSTATUS pst = 0;
            if (tt_probe_read_val((void *const *)((const uint8_t *)p + info.inline_off) + 1, &live, &pst))
                info.val = live;
        }
        if (out_val) *out_val = info.val;
        if (out_flags) *out_flags = info.flags;
    }
    return found;
}

static inline __attribute__((always_inline)) bool heap_user_info_get_val(const void *p, void **out_val, ULONG *out_flags)
{
    if (__builtin_expect(!heap_user_info_maybe(p), 1)) return false;
    return heap_user_info_get_val_slow(p, out_val, out_flags);
}

static WINAPI void __attribute__((noinline, cold)) heap_user_info_detach_inline_slow(const void *p)
{
    bool has_inline = false;
    size_t off = 0;
    pthread_mutex_lock(&g_heap_meta_lock);
    auto it = g_heap_user_info.find(p);
    if (it != g_heap_user_info.end() && it->second.has_inline) {
        has_inline = true;
        off = it->second.inline_off;
    }
    pthread_mutex_unlock(&g_heap_meta_lock);
    if (!has_inline) return;
    void *live = NULL;
    bool got = tt_peek_ptr((void *const *)((const uint8_t *)p + off) + 1, &live);
    pthread_mutex_lock(&g_heap_meta_lock);
    it = g_heap_user_info.find(p);
    if (it != g_heap_user_info.end() && it->second.has_inline) {
        if (got) it->second.val = live;
        it->second.has_inline = false;
        it->second.inline_off = 0;
    }
    pthread_mutex_unlock(&g_heap_meta_lock);
}

static WINAPI void __attribute__((noinline, cold)) heap_user_info_move(const void *old_p, const void *new_p)
{
    heap_user_info_detach_inline_slow(old_p);
    pthread_mutex_lock(&g_heap_meta_lock);
    auto it = g_heap_user_info.find(old_p);
    if (it != g_heap_user_info.end()) {
        if (new_p == old_p) {
            it->second.has_inline = false;
            it->second.inline_off = 0;
        } else {
            auto dst_it = g_heap_user_info.find(new_p);
            if (dst_it != g_heap_user_info.end()) {
                dst_it->second = it->second;
                dst_it->second.has_inline = false;
                dst_it->second.inline_off = 0;
                g_heap_user_info.erase(it);
                heap_user_info_bloom_del_locked(old_p);
            } else {
                auto nh = g_heap_user_info.extract(it);
                nh.key() = new_p;
                nh.mapped().has_inline = false;
                nh.mapped().inline_off = 0;
                g_heap_user_info.insert(std::move(nh));
                if (!heap_user_info_bloom_add_locked(new_p))
                    heap_user_info_bloom_del_locked(old_p);
            }
        }
    }
    pthread_mutex_unlock(&g_heap_meta_lock);
}

static void __attribute__((noinline, cold)) heap_meta_purge_heap(HANDLE h, std::vector<void *> *to_free)
{
    pthread_mutex_lock(&g_heap_meta_lock);
    g_heap_compat.erase(h);
    if (!g_heap_user_info.empty()) {
        for (auto it = g_heap_user_info.begin(); it != g_heap_user_info.end(); ) {
            if (it->second.heap == h) {
                const void *key = it->first;
                it = g_heap_user_info.erase(it);
                heap_user_info_bloom_del_locked(key);
            } else ++it;
        }
    }
    pthread_mutex_unlock(&g_heap_meta_lock);
    extern void tt_ntdll_heap_destroy_hook(HANDLE h, std::vector<void *> *to_free);
    tt_ntdll_heap_destroy_hook(h, to_free);
}

static WINAPI bool __attribute__((noinline, cold)) heap_compat_set(HANDLE h, ULONG val)
{
    bool ok = false;
    pthread_mutex_lock(&g_heap_meta_lock);
    if (g_heap_compat.count(h) || tt::try_hash_insert_probe(g_heap_compat)) {
        g_heap_compat[h] = val;
        ok = true;
    }
    pthread_mutex_unlock(&g_heap_meta_lock);
    return ok;
}

struct RTL_HEAP_PARAMETERS_ {
    ULONG Length;
    TT_PAD64(pad0)
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    xheap::commit_routine_t CommitRoutine;
    SIZE_T Reserved[2];
};

static WINAPI DWORD tt_RtlGetProcessHeaps(DWORD n, HANDLE *hs)
{
    tt::KeepLastError keep;
    return tt_GetProcessHeaps(n, hs);
}

static WINAPI HANDLE tt_RtlCreateHeap(ULONG flags, void *base, SIZE_T reserve, SIZE_T commit, void *lock, void *params)
{
    (void)lock;
    tt::KeepLastError keep;
    xheap::commit_routine_t commit_fn = nullptr;
    if (params) {
        ULONG plen = 0;
        NTSTATUS pst = 0;
        if (!tt_probe_read_range(params, sizeof(ULONG), &pst) || !tt_probe_peek_copy(&plen, params, sizeof(ULONG))) return nullptr;
        static constexpr size_t need_p = offsetof(RTL_HEAP_PARAMETERS_, CommitRoutine) + sizeof(((RTL_HEAP_PARAMETERS_ *)0)->CommitRoutine);
        if (plen >= need_p) {
            RTL_HEAP_PARAMETERS_ p = {};
            if (!tt_probe_read_range(params, need_p, &pst) || !tt_probe_peek_copy(&p, params, need_p)) return nullptr;
            commit_fn = p.CommitRoutine;
            if (!commit && p.InitialCommit) commit = p.InitialCommit;
            if (!reserve && p.InitialReserve) reserve = p.InitialReserve;
        }
    }
    if (commit_fn && (!base || !tt_code_callable((const void *)commit_fn))) return nullptr;   /* Win11: CommitRoutine requires caller-supplied HeapBase & callable target */
    /* HEAP_GROWABLE (or no ReserveSize): ReserveSize is only the first reservation, the heap grows past it.
     * HeapCreate(i, m) is RtlCreateHeap(m ? 0 : HEAP_GROWABLE, NULL, m, i). Bug: a growable heap with a
     * ReserveSize was made fixed, so its allocations failed once it was full (AoE3DE crashed at start). */
    if (base) return (HANDLE)xheap_create_internal(flags, commit, reserve, false, base, commit_fn);
    return xheap_create(flags, commit, (flags & HEAP_GROWABLE_) ? 0 : reserve);
}
extern "C" void WINAPI tt_DbgBreakPoint(void);
static WINAPI HANDLE tt_RtlDestroyHeap(HANDLE h)
{
    if (!h) return nullptr;
    if (is_process_heap_handle(h)) return h;
    tt::KeepLastError keep;
    if (!tt_HeapDestroy(h)) {
        uint8_t *peb = tt_current_peb();
        uint8_t bd = 0;
        if (peb && tt_peek_u8(peb + PEB_BeingDebugged, &bd) && bd) {
            auto ods = (void (WINAPI *)(const char *))tt_builtin_lookup("kernel32", "OutputDebugStringA");
            if (ods) ods("HEAP: Invalid heap handle\n");
            tt_DbgBreakPoint();
        }
        return h;
    }
    return nullptr;
}
static WINAPI TT_NOSP BOOLEAN tt_RtlLockHeap(HANDLE h)
{
    xheap *x = xheap_lookup(h);
    if (__builtin_expect(!x, 0)) return FALSE;
    if (x->flags & 1 /* HEAP_NO_SERIALIZE */) return TRUE;
    pthread_t o = __atomic_load_n(&x->owner, __ATOMIC_RELAXED);
    if (o && o == tl_heap_self) { x->locks++; return TRUE; }
    return (BOOLEAN)heap_lock_slow(x);
}
static WINAPI TT_NOSP BOOLEAN tt_RtlUnlockHeap(HANDLE h)
{
    xheap *x = xheap_lookup(h);
    if (__builtin_expect(!x, 0)) return FALSE;
    if (x->flags & 1 /* HEAP_NO_SERIALIZE */) return TRUE;
    pthread_t o = __atomic_load_n(&x->owner, __ATOMIC_RELAXED);
    if (__builtin_expect(!o || o != tl_heap_self, 0)) return FALSE;
    if (--x->locks) return TRUE;
    return (BOOLEAN)heap_unlock_slow(x);
}
static WINAPI ULONG tt_RtlCompactHeap(HANDLE h, ULONG f) { tt::KeepLastError keep; return (ULONG)tt_HeapCompact(h, f); }
static WINAPI BOOLEAN tt_RtlValidateHeap(HANDLE h, ULONG f, const void *p) { tt::KeepLastError keep; return (BOOLEAN)tt_HeapValidate(h, f, p); }

static WINAPI TT_NOSP NTSTATUS tt_RtlWalkHeap(HANDLE heap, void *entry_ptr)
{
    NTSTATUS pst = 0;
    if (!entry_ptr) return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    rtl_heap_entry_ *e = (rtl_heap_entry_ *)entry_ptr;
    if (!tt_probe_write_range(e, sizeof(*e), &pst)) return pst;
    PROCESS_HEAP_ENTRY_ pe = {};
    pe.lpData = e->lpData;
    pe.cbData = (DWORD)e->cbData;
    pe.cbOverhead = e->cbOverhead;
    pe.iRegionIndex = e->iRegionIndex;
    if (e->wFlags & 0x0002u) pe.wFlags = PROCESS_HEAP_REGION_;
    else if (e->wFlags & 0x1000u) pe.wFlags = PROCESS_HEAP_UNCOMMITTED_RANGE_;
    else if (e->wFlags & 0x0001u) pe.wFlags = PROCESS_HEAP_ENTRY_BUSY_;
    DWORD saved = tt_get_last_error();
    bool is_lfh = false;
    BOOL ok = heap_walk_impl(heap, &pe, &is_lfh);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved);
    if (!ok) {
        if (err == ERROR_NO_MORE_ITEMS) return (NTSTATUS)0x8000001A; /* STATUS_NO_MORE_ENTRIES */
        if (err == ERROR_INVALID_HANDLE) return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
        return (NTSTATUS)0xC000000D;
    }
    e->lpData = pe.lpData;
    e->cbData = pe.cbData;
    e->cbOverhead = pe.cbOverhead;
    e->iRegionIndex = pe.iRegionIndex;
    if (pe.wFlags & PROCESS_HEAP_REGION_) {
        e->wFlags = is_lfh ? (0x8000u | 0x0002u) : 0x0002u; /* RTL_HEAP_ENTRY_REGION (+ LFH) */
        e->Region.dwCommittedSize = pe.Region.dwCommittedSize;
        e->Region.dwUnCommittedSize = pe.Region.dwUnCommittedSize;
        e->Region.lpFirstBlock = pe.Region.lpFirstBlock;
        e->Region.lpLastBlock = pe.Region.lpLastBlock;
    } else if (pe.wFlags & PROCESS_HEAP_UNCOMMITTED_RANGE_) {
        e->wFlags = 0x1000u; /* RTL_HEAP_ENTRY_UNCOMMITTED */
        memset(&e->Region, 0, sizeof(e->Region));
    } else {
        if (is_lfh) e->wFlags = (pe.wFlags & PROCESS_HEAP_ENTRY_BUSY_) ? (0x8000u | 0x0001u) : 0x8000u;
        else e->wFlags = (pe.wFlags & PROCESS_HEAP_ENTRY_BUSY_) ? (0x4000u | 0x0010u | 0x0001u) : 0u;
        e->Block.hMem = pe.Block.hMem;
        memcpy(e->Block.dwReserved, pe.Block.dwReserved, sizeof(e->Block.dwReserved));
    }
    return 0;
}

static WINAPI NTSTATUS tt_RtlQueryHeapInformation(HANDLE h, ULONG cls, void *info, SIZE_T sz_in, SIZE_T *sz_out)
{
    NTSTATUS pst = 0;
    if (cls == 0 /* HeapCompatibilityInformation */) {
        if (!h) return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION: Win11 dereferences HeapHandle */
        xheap *x = xheap_lookup(h);
        if (!x) return (NTSTATUS)0xC0000008;
        if (sz_out && !tt_probe_write_val(sz_out, (SIZE_T)sizeof(ULONG), &pst)) return pst;
        if (sz_in < sizeof(ULONG)) return (NTSTATUS)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */
        if (!info) return (NTSTATUS)0xC0000005;
        ULONG val = __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE) ? 2u : 0u;
        pthread_mutex_lock(&g_heap_meta_lock);
        auto it = g_heap_compat.find(h);
        if (it != g_heap_compat.end()) val = it->second;
        pthread_mutex_unlock(&g_heap_meta_lock);
        if (!tt_probe_write_val((ULONG *)info, val, &pst)) return pst;
        return 0;
    }
    if (cls == 1 /* HeapEnableTerminationOnCorruption */) {
        if (sz_out && !tt_probe_write_val(sz_out, (SIZE_T)sizeof(ULONG), &pst)) return pst;
        if (sz_in < sizeof(ULONG)) return (NTSTATUS)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */
        if (!info) return (NTSTATUS)0xC0000005;
        ULONG val = __atomic_load_n(&g_heap_term_on_corrupt, __ATOMIC_RELAXED) ? 1u : 0u;
        if (!tt_probe_write_val((ULONG *)info, val, &pst)) return pst;
        return 0;
    }
    if (cls == 2 /* HeapExtendedInformation */) {
        const SIZE_T need = TT_64 ? 80u : 52u;
        if (!info || sz_in < need) return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
        HANDLE proc = NULL;
        if (!tt_probe_read_val((const HANDLE *)info, &proc, &pst)) return pst;
        if (!proc || (proc != (HANDLE)(LONG_PTR)-1 && !tt::handle(proc, TT_OBJ_PROCESS)))
            return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
        return (NTSTATUS)0xC0000003;
    }
    return (NTSTATUS)0xC0000003; /* STATUS_INVALID_INFO_CLASS */
}
/* HeapQueryInformation: RtlQueryHeapInformation and its status as the last error (bug: it said 2 for every handle) */
static WINAPI BOOL tt_HeapQueryInformation(HANDLE h, int cls, void *info, SIZE_T len, SIZE_T *ret)
{
    NTSTATUS st = tt_RtlQueryHeapInformation(h, (ULONG)cls, info, len, ret);
    if (!st) return TRUE;
    tt_set_last_nt_error(st);
    return FALSE;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetHeapInformation(HANDLE h, ULONG cls, void *info, SIZE_T sz)
{
    NTSTATUS pst = 0;
    if (cls == 0 /* HeapCompatibilityInformation */) {
        if (sz < sizeof(ULONG)) return (NTSTATUS)0xC0000023;
        if (!info) return (NTSTATUS)0xC0000005;
        xheap *x = xheap_lookup(h);
        if (!x) return (NTSTATUS)0xC0000008;
        ULONG val = 0;
        if (!tt_probe_read_val((const ULONG *)info, &val, &pst)) return pst;
        /* as HeapSetInformation: LFH only, not on a HEAP_NO_SERIALIZE or fixed-size heap */
        if (val != 2) return (NTSTATUS)0xC0000001; /* STATUS_UNSUCCESSFUL */
        if ((x->flags & 1) || x->fixed || x->external_base) return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
        xheap_request_lfh(x);
        if (!heap_compat_set(h, 2u)) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
        return 0;
    }
    if (cls == 1 /* HeapEnableTerminationOnCorruption */) { __atomic_store_n(&g_heap_term_on_corrupt, true, __ATOMIC_RELAXED); return 0; }
    return 0;
}

static void *mem_lookup_moveable_handle(const void *ptr);

static WINAPI BOOLEAN tt_RtlGetUserInfoHeap(HANDLE h, ULONG f, void *ptr, void **user_val, ULONG *user_flags)
{
    tt::KeepLastError keep;
    NTSTATUS pst = 0;
    if (user_flags) tt_probe_write_val(user_flags, (ULONG)0, &pst);
    if (!ptr || !heap_validate_sysv(h, f, ptr)) {
        if (user_val) tt_probe_write_val(user_val, (void *)nullptr, &pst);
        return FALSE;
    }
    heap_user_info_ info = {};
    bool found = false;
    if (heap_user_info_maybe(ptr)) {
        pthread_mutex_lock(&g_heap_meta_lock);
        auto it = g_heap_user_info.find(ptr);
        if (it != g_heap_user_info.end()) { info = it->second; found = true; }
        pthread_mutex_unlock(&g_heap_meta_lock);
    }
    bool have_val = found;
    if (found && info.has_inline) {
        void *live = NULL;
        if (tt_probe_read_val((void *const *)((const uint8_t *)ptr + info.inline_off) + 1, &live, &pst))
            info.val = live;
    } else if (!found && (!h || h == (HANDLE)process_heap())) {
        if (void *mh = mem_lookup_moveable_handle(ptr)) { info.val = mh; info.flags = 0x200u; have_val = true; }
    }
    if (have_val && user_val && !tt_probe_write_val(user_val, info.val, &pst)) return FALSE;
    if (user_flags && !tt_probe_write_val(user_flags, info.flags, &pst)) return FALSE;
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlSetUserValueHeap(HANDLE h, ULONG f, void *ptr, void *user_val)
{
    tt::KeepLastError keep;
    if (!ptr || !heap_validate_sysv(h, f, ptr)) return FALSE;
    void *mh = (!h || h == (HANDLE)process_heap()) ? mem_lookup_moveable_handle(ptr) : NULL;
    bool has_inline = false;
    size_t inline_off = 0;
    {
        tt::SysvScopedLock lk(g_heap_meta_lock);
        auto it = g_heap_user_info.find(ptr);
        if (it != g_heap_user_info.end()) {
            it->second.heap = h;
            it->second.val = user_val;
            has_inline = it->second.has_inline;
            inline_off = it->second.inline_off;
        } else {
            if (!tt::try_hash_insert_probe(g_heap_user_info)) return FALSE;
            g_heap_user_info.emplace(ptr, heap_user_info_{ h, user_val, mh ? 0x200u : 0u, false, 0 });
            heap_user_info_bloom_add_locked(ptr);
        }
    }
    if (has_inline) {
        NTSTATUS pst = 0;
        tt_probe_write_val((void **)((uint8_t *)ptr + inline_off) + 1, user_val, &pst);
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlSetUserFlagsHeap(HANDLE h, ULONG f, void *ptr, ULONG clear_flags, ULONG set_flags)
{
    if ((clear_flags | set_flags) & ~0xE00u) return FALSE;
    tt::KeepLastError keep;
    if (!ptr || !heap_validate_sysv(h, f, ptr)) return FALSE;
    void *mh = (!h || h == (HANDLE)process_heap()) ? mem_lookup_moveable_handle(ptr) : NULL;
    {
        tt::SysvScopedLock lk(g_heap_meta_lock);
        auto it = g_heap_user_info.find(ptr);
        bool inserted = false;
        if (it == g_heap_user_info.end()) {
            if (!tt::try_hash_insert_probe(g_heap_user_info)) return FALSE;
            it = g_heap_user_info.emplace(ptr, heap_user_info_{ h, mh, mh ? 0x200u : 0u, false, 0 }).first;
            inserted = true;
        }
        heap_user_info_ &ent = it->second;
        ent.heap = h;
        ent.flags = (ent.flags & ~clear_flags) | set_flags;
        if (inserted) heap_user_info_bloom_add_locked(ptr);
    }
    return TRUE;
}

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
enum { MEM_USED = 1, MEM_MOVEABLE = 2, MEM_DISCARDABLE = 4, MEM_DISCARDED = 8, MEM_BUSY = 0x10, MEM_DDESHARE = 0x8000 };
struct mem_entry {
    union { struct { uint16_t flags; uint8_t lock; }; mem_entry *next_free; };   /* a free entry's link is aligned: MEM_USED clear */
    void *ptr;
};
static_assert(sizeof(mem_entry) == 2 * sizeof(void *), "handles rely on the entry layout");
#define MEM_HANDLES ((size_t)0x10000)   /* as many as Windows has: the next LocalAlloc fails */
static mem_entry *mem_entries, *mem_fresh, *mem_free_head, *mem_free_tail;   /* guarded by mem_handle_lock */
alignas(32) static mem_entry mem_free_sentinels[2];   /* &mem_free_sentinels[1] has non-zero low 16 bits and bit 0 clear */
static tt::FastRwLock mem_handle_lock;
static inline __attribute__((always_inline)) void mem_handles_rdlock(void) { tt_fast_rwlock_rdlock_ns(&mem_handle_lock); }
static inline __attribute__((always_inline)) void mem_handles_wrlock(void) { tt_fast_rwlock_wrlock_ns(&mem_handle_lock); }
static inline __attribute__((always_inline)) void mem_handles_unlock(void) { tt_fast_rwlock_unlock_ns(&mem_handle_lock); }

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
    if (!mem_ptr_shaped(p) || (uintptr_t)p < 0x10000 || !peek_inline((const size_t *)p - 1, &w)) return false;
    if (w == heap_magic(p) || xh_match_live(p, w)) return true;   /* (a private heap's block too) */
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
static inline void *mem_handle_of(mem_entry *m) { return &m->ptr; }
static void *mem_lookup_moveable_handle(const void *ptr)
{
    tt::ScopedFastRdLock lk(mem_handle_lock);
    mem_entry *m = mem_hash_find(ptr);
    return (m && (m->flags & MEM_USED)) ? mem_handle_of(m) : NULL;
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
        void *t = tt_vm_mmap_user(MEM_HANDLES * sizeof(mem_entry), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (t == MAP_FAILED) return NULL;
        tt_vm_hide_range(t, MEM_HANDLES * sizeof(mem_entry));
        mem_fresh = (mem_entry *)t;
        __atomic_store_n(&mem_entries, (mem_entry *)t, __ATOMIC_RELEASE);
    }
    mem_entry *m;
    if (mem_fresh < mem_entries + MEM_HANDLES) m = mem_fresh++;
    else if ((m = mem_free_head) && m != &mem_free_sentinels[1]) {
        mem_free_head = (m->next_free == &mem_free_sentinels[1]) ? NULL : m->next_free;
        if (!mem_free_head) mem_free_tail = NULL;
    } else return NULL;
    m->next_free = NULL;
    m->flags = MEM_USED | MEM_MOVEABLE; m->lock = 0; m->ptr = NULL;
    return m;
}
static void mem_entry_release(mem_entry *m)
{
    mem_set_ptr(m, NULL);
    m->next_free = &mem_free_sentinels[1];   /* non-null aligned link: clears MEM_USED and guarantees non-zero low 16 bits */
    if (mem_free_tail) mem_free_tail->next_free = m; else mem_free_head = m;
    mem_free_tail = m;
}

/* Windows GlobalAlloc/LocalAlloc(LMEM_MOVEABLE) allocates backing storage with HEAP_ADD_USER_INFO
 * (+2*sizeof(void*) bytes), putting small moveable blocks in a distinct LFH size class from fixed blocks. */
static void *heap_alloc_moveable_backing(size_t n, bool zero, size_t room = 0)
{
    const size_t pad = 2 * sizeof(void *);
    if (n > (size_t)-1 / 4 - pad) return NULL;
    void *p = heap_alloc(n + pad, zero, room);
    if (!p) return NULL;
    if (((const size_t *)p)[-1] == heap_magic(p)) ((size_t *)p)[-2] = n;
    else xh_set_user_size(p, n);
    return p;
}

static inline __attribute__((always_inline)) bool heap_peek_word_fast(const void *a, size_t *out)
{
#ifdef __x86_64__
    int64_t v;
    if (!tt_peek_i64(a, &v)) return false;
    *out = (size_t)v;
    return true;
#else
    uint32_t v;
    if (!tt_peek_u32(a, &v)) return false;
    *out = (size_t)v;
    return true;
#endif
}
static inline __attribute__((always_inline)) bool mem_fixed_valid_fast(const void *p)
{
    size_t w;
    if (!mem_ptr_shaped(p) || (uintptr_t)p < 0x10000 || !heap_peek_word_fast((const size_t *)p - 1, &w)) return false;
    if (w == heap_magic(p) || xh_match_live(p, w)) return true;
    size_t sz = w & ~(size_t)7;
    return !((uintptr_t)p & 15) && sz >= 32 && (uint64_t)sz <= ((uint64_t)1 << 40);
}
static WINAPI __attribute__((noinline)) void *local_alloc_moveable(UINT f, SIZE_T n, uint16_t extra_flags = 0)
{
    void *p = NULL;
    if (n && !(p = heap_alloc_moveable_backing(n, f & LMEM_ZEROINIT_))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    mem_entry *m;
    {
        tt::ScopedFastWrLock lk(mem_handle_lock);
        m = mem_entry_new();
        if (m) {
            if (f & LMEM_DISCARDABLE_) m->flags |= MEM_DISCARDABLE;
            if (!n) m->flags |= MEM_DISCARDED;
            m->flags |= extra_flags;
            mem_set_ptr(m, p);
        }
    }
    if (!m) { if (p) tt_heap_free(p); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return mem_handle_of(m);
}
extern "C" WINAPI TT_NOSP void *tt_LocalAlloc(UINT f, SIZE_T n)
{
    if (__builtin_expect(f & ~0x0F72u /* LMEM_VALID_FLAGS */, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (__builtin_expect(f & LMEM_MOVEABLE_, 0)) return local_alloc_moveable(f, n);
    void *p = tt_heap_alloc_ms(n, (f & LMEM_ZEROINIT_) != 0);
    if (__builtin_expect(!p, 0)) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return p;
}
/* the entry of a handle, when no LocalReAlloc is at work on it (mem_handle_lock held in read or write mode). */
extern void tt_futex_wait_look(uint32_t *word, uint32_t expected);
static uint32_t mem_idle_gen = 0;
static uint32_t mem_idle_waiters = 0;
static WINAPI mem_entry *mem_from_handle_idle_rd(void *h)
{
    mem_entry *m;
    while ((m = mem_from_handle(h)) && (m->flags & MEM_BUSY)) {
        uint32_t g = __atomic_load_n(&mem_idle_gen, __ATOMIC_ACQUIRE);
        __atomic_fetch_add(&mem_idle_waiters, 1u, __ATOMIC_SEQ_CST);
        mem_handles_unlock();
        tt_futex_wait_look(&mem_idle_gen, g);
        __atomic_fetch_sub(&mem_idle_waiters, 1u, __ATOMIC_ACQ_REL);
        mem_handles_rdlock();
    }
    return m;
}
static mem_entry *mem_from_handle_idle_wr(void *h)
{
    mem_entry *m;
    while ((m = mem_from_handle(h)) && (m->flags & MEM_BUSY)) {
        uint32_t g = __atomic_load_n(&mem_idle_gen, __ATOMIC_ACQUIRE);
        __atomic_fetch_add(&mem_idle_waiters, 1u, __ATOMIC_SEQ_CST);
        mem_handles_unlock();
        tt_futex_wait_look(&mem_idle_gen, g);
        __atomic_fetch_sub(&mem_idle_waiters, 1u, __ATOMIC_ACQ_REL);
        mem_handles_wrlock();
    }
    return m;
}
static WINAPI __attribute__((noinline)) void *local_free_handle(void *h)
{
    mem_handles_wrlock();
    mem_entry *m = mem_from_handle_idle_wr(h);
    void *p = m ? m->ptr : NULL;
    if (m) mem_entry_release(m);
    mem_handles_unlock();
    if (m) { if (p) tt_heap_free(p); return NULL; }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return h;
}
static WINAPI __attribute__((noinline, cold)) void *local_free_bad_ptr(void *h)
{
    size_t w;
    /* a pointer to nowhere is ERROR_NOACCESS on Windows */
    if (mem_ptr_shaped(h) && ((uintptr_t)h < 2 * sizeof(size_t) || !tt_peek_word((const size_t *)h - 1, &w))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return h;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return h;
}
extern "C" WINAPI TT_NOSP void *tt_LocalFree(void *h)
{
    if (!h) return NULL;
    if (__builtin_expect(!mem_handle_shaped(h), 1)) {
        if (__builtin_expect(mem_fixed_valid_fast(h), 1)) {
            if (__builtin_expect(heap_free_status(h) == 0, 1)) return NULL;
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return h;
        }
        return local_free_bad_ptr(h);
    }
    return local_free_handle(h);
}
WINAPI TT_NOSP void *tt_local_alloc(size_t n, bool zero) { return tt_heap_alloc_ms(n, zero); }
static WINAPI __attribute__((noinline, cold)) void *local_lock_moveable(void *h)
{
    void *p = NULL;
    DWORD err = 0;
    mem_handles_rdlock();
    mem_entry *m = mem_from_handle_idle_rd(h);
    if (!m) err = ERROR_INVALID_HANDLE;
    else if (!(p = m->ptr)) err = ERROR_DISCARDED_;
    else {
        /* Saturate lock count at GMEM_LOCKCOUNT (0xFF) atomically under shared rdlock. */
        uint8_t cur = __atomic_load_n(&m->lock, __ATOMIC_RELAXED);
        while (cur < 0xFF && !__atomic_compare_exchange_n(&m->lock, &cur, (uint8_t)(cur + 1), false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    }
    mem_handles_unlock();
    if (err) tt_set_last_error(err);
    return p;
}
/* the block of a handle, locked (LocalLock): a fixed block is its own pointer */
extern "C" WINAPI TT_NOSP void *tt_LocalLock(void *h)
{
    if (__builtin_expect(!h, 0)) return NULL;
    if (__builtin_expect(mem_ptr_shaped(h), 1)) {   /* a pointer is returned when there is memory behind it (Windows probes it) */
        size_t w;
        return heap_peek_word_fast(h, &w) ? h : NULL;
    }
    return local_lock_moveable(h);
}
static WINAPI __attribute__((noinline, cold)) BOOL local_unlock_moveable(void *h)
{
    BOOL ret = FALSE; DWORD err = 0;
    {
        tt::ScopedFastRdLock lk(mem_handle_lock);
        mem_entry *m = mem_from_handle(h);
        if (!m) err = ERROR_INVALID_HANDLE;
        else {
            uint8_t cur = __atomic_load_n(&m->lock, __ATOMIC_RELAXED);
            for (;;) {
                if (!cur) { err = ERROR_NOT_LOCKED_; break; }
                if (__atomic_compare_exchange_n(&m->lock, &cur, (uint8_t)(cur - 1), false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                    ret = (cur - 1) != 0;
                    err = 0;
                    break;
                }
            }
        }
    }
    if (!ret) tt_set_last_error(err);
    return ret;
}
/* LocalUnlock: TRUE while the block is still locked; FALSE with NO_ERROR when this was the last
 * lock, with ERROR_NOT_LOCKED when there was none (and for a fixed block) */
extern "C" WINAPI TT_NOSP BOOL tt_LocalUnlock(void *h)
{
    if (__builtin_expect(mem_ptr_shaped(h), 1)) { tt_set_last_error(ERROR_NOT_LOCKED_); return FALSE; }
    return local_unlock_moveable(h);
}
static WINAPI __attribute__((noinline, cold)) SIZE_T local_size_moveable(void *h)
{
    mem_handles_rdlock();
    mem_entry *m = mem_from_handle_idle_rd(h);
    SIZE_T n = m && m->ptr ? tt_heap_size_ms(m->ptr) : 0;
    mem_handles_unlock();
    if (m) return n;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return 0;
}
extern "C" WINAPI TT_NOSP SIZE_T tt_LocalSize(void *h)
{
    if (__builtin_expect(!mem_handle_shaped(h), 1)) {
        if (__builtin_expect(mem_fixed_valid_fast(h), 1)) return tt_heap_size_ms(h);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return local_size_moveable(h);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static bool mem_probe_fault(const void *p, size_t n, bool write, NTSTATUS *st_out, const void **addr_out)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + n - 1;
    if (!a || a > max || last < a || last > max) {
        *st_out = STATUS_ACCESS_VIOLATION;
        *addr_out = p;
        return false;
    }
    uintptr_t cur = a;
    for (;;) {
        uint8_t b;
        bool ok = write ? tt_touch_write_byte((void *)cur) : tt_peek_u8((const void *)cur, &b);
        if (!ok) {
            *st_out = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
            *addr_out = (const void *)cur;
            return false;
        }
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
/* LocalReAlloc. LMEM_MODIFY only changes the flags (a moveable block can become discardable).
 * Otherwise an unlocked moveable block moves freely and keeps its handle; a locked one stays
 * where its lock holders see it unless LMEM_MOVEABLE allows the move (ERROR_NOT_ENOUGH_MEMORY when
 * it cannot grow in place). Size 0 with LMEM_MOVEABLE discards an unlocked block.
 * A fixed block without LMEM_MOVEABLE is resized in place only (ERROR_NOT_ENOUGH_MEMORY when it
 * cannot grow in place, leaving the original block intact); with LMEM_MOVEABLE it may relocate. */
static NTSTATUS mem_fault_status(void) { return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION; }
/* heap_zero_grown for tt_LocalReAlloc: false and the fault, when the program protected a page */
static bool mem_zero_grown(void *p, size_t old, size_t n, NTSTATUS *st, const void **addr)
{
    size_t done = 0;
    tt_peek_fault_vm = 0;
    if (n <= old || tt_poke_zero((uint8_t *)p + old, heap_written_end(p, old, n) - old, &done)) return true;
    *st = mem_fault_status();
    *addr = (const uint8_t *)p + old + done;
    return false;
}
static void *mem_block_realloc(void *p, size_t n, bool zero, bool in_place)
{
    bool z = zero || tt_proton_heap_zero;
    if (!in_place) return tt_heap_realloc(p, n, z);
    heap_kind k = heap_classify(p);
    if (k == HEAP_OURS) return heap_resize_in_place(p, n, false, z) ? p : NULL;
    size_t old = k == HEAP_PRIVATE ? xh_user_size(p) : 0;
    if (!tt_heap_resize_in_place(p, n)) return NULL;
    if (z) heap_zero_grown(p, old, n);
    return p;
}
extern "C" WINAPI void *tt_LocalReAlloc(void *h, SIZE_T n, UINT f)
{
    void *ret = NULL; DWORD err = 0;
    bool zero = f & LMEM_ZEROINIT_;
    if (mem_handle_shaped(h)) {
        void *np = NULL;   /* the block it moves to, made for one that had np_for bytes */
        size_t np_for = 0;
        for (;;) {
            void *old = NULL, *free_after = NULL, *moved_from = NULL, *moved_to = NULL;
            bool do_resize = false, in_place = false;
            mem_handles_wrlock();
            mem_entry *m = mem_from_handle_idle_wr(h);
            if (!m) err = ERROR_INVALID_HANDLE;
            else if (f & LMEM_MODIFY_) { if (f & LMEM_DISCARDABLE_) m->flags |= MEM_DISCARDABLE; ret = h; }
            else if (f & LMEM_DISCARDABLE_) err = ERROR_INVALID_PARAMETER;
            else if (n) {
                in_place = m->lock && !(f & LMEM_MOVEABLE_);
                old = m->ptr;
                /* (a region: others wait until it is not busy any more, so SuspendThread and TerminateThread stop the thread after
                 * that. So nothing in it touches the program's memory in a way that may fault, and no block is allocated in it) */
                tt_nosuspend_enter();
                m->flags |= MEM_BUSY;   /* pin entry across unlocked alloc/copy/zero against GlobalFree+GlobalAlloc ABA */
                do_resize = true;
            } else if ((f & LMEM_MOVEABLE_) && !m->lock) {
                free_after = m->ptr;
                mem_set_ptr(m, NULL); m->flags |= MEM_DISCARDED; ret = h;
            } else err = ERROR_INVALID_PARAMETER;
            mem_handles_unlock();

            if (free_after) { tt_heap_free(free_after); break; }
            if (!do_resize) break;

            bool z = zero || tt_proton_heap_zero;
            bool resized_in_place = false, need_alloc = false, moved = false;
            size_t old_sz = 0;
            NTSTATUS fault_st = 0;
            bool fault_write = false;
            const void *fault_addr = NULL;

            if (!old) {
                need_alloc = true;
            } else {
                tt_peek_fault_vm = 0;
                heap_kind k = heap_classify(old);
                if (k == HEAP_NOACCESS) {
                    fault_st = mem_fault_status();
                    fault_addr = (const size_t *)old - 1;
                } else if (k == HEAP_BAD) {
                    err = ERROR_INVALID_HANDLE;
                } else if (k == HEAP_OURS) {
                    lfh_slab *s = lfh_slab_of(old);
                    void *xh_raw = NULL;
                    uint32_t cap = 0;
                    tt_peek_fault_vm = 0;
                    if (!peek_inline((const size_t *)old - 2, &old_sz) ||
                        !tt_peek_ptr(&s->heap, &xh_raw) ||
                        !tt_peek_u32(&s->cap, &cap)) {
                        fault_st = mem_fault_status();
                        fault_addr = (const void *)tt_peek_fault_addr;
                    } else if (!xh_raw) {
                        err = ERROR_INVALID_HANDLE;
                    } else {
                        xheap *xh = (xheap *)xh_raw;
                        bool can_inplace = in_place ? (n <= cap)
                                                    : (n <= cap && !(cap > 256 && n * 4 < cap));
                        if (can_inplace) {
                            xh_held taken = (xh_held)0;
                            if (__builtin_expect(__atomic_load_n(&xh->owner, __ATOMIC_ACQUIRE) != 0, 0)) {
                                taken = xh_enter(xh);
                                tt_peek_fault_vm = 0;
                                heap_kind rk = heap_classify(old);
                                if (rk == HEAP_NOACCESS) {
                                    fault_st = mem_fault_status();
                                    fault_addr = (const size_t *)old - 1;
                                    xh_leave(xh, taken);
                                    can_inplace = false;
                                } else if (rk != HEAP_OURS) {
                                    err = ERROR_INVALID_HANDLE;
                                    xh_leave(xh, taken);
                                    can_inplace = false;
                                } else {
                                    s = lfh_slab_of(old);
                                    tt_peek_fault_vm = 0;
                                    if (!tt_peek_u32(&s->cap, &cap) || !peek_inline((const size_t *)old - 2, &old_sz)) {
                                        fault_st = mem_fault_status();
                                        fault_addr = (const void *)tt_peek_fault_addr;
                                        xh_leave(xh, taken);
                                        can_inplace = false;
                                    } else {
                                        can_inplace = in_place ? (n <= cap) : (n <= cap && !(cap > 256 && n * 4 < cap));
                                        if (!can_inplace) xh_leave(xh, taken);
                                    }
                                }
                            }
                            if (can_inplace) {
                                if (!mem_probe_fault((const size_t *)old - 2, sizeof(size_t), true, &fault_st, &fault_addr)) {
                                    fault_write = true;
                                } else {
                                    heap_user_info_detach_inline(old);   /* (it reads what the zeros go over) */
                                    if (z && !mem_zero_grown(old, old_sz, n, &fault_st, &fault_addr)) {
                                        fault_write = true;
                                    } else {
                                        tt_peek_fault_vm = 0;
                                        if (!tt_poke((size_t *)old - 2, n)) {
                                            fault_st = mem_fault_status(); fault_addr = (const size_t *)old - 2; fault_write = true;
                                        } else resized_in_place = true;
                                    }
                                }
                                if (taken) xh_leave(xh, taken);
                            } else if (!fault_st && !err) {
                                if (in_place) err = ERROR_NOT_ENOUGH_MEMORY;
                                else need_alloc = true;
                            }
                        } else if (in_place) {
                            err = ERROR_NOT_ENOUGH_MEMORY;
                        } else {
                            need_alloc = true;
                        }
                    }
                } else if (k == HEAP_PRIVATE) {
                    xchunk *c = xh_chunk(old);
                    size_t csz = 0, c_size = 0;
                    tt_peek_fault_vm = 0;
                    if (!xh_peek_sizes(old, &old_sz, &csz, &c_size)) {
                        fault_st = mem_fault_status();
                        fault_addr = (const void *)tt_peek_fault_addr;
                    } else {
                        size_t need = xh_need(n);
                        bool hdr_ok = mem_probe_fault(c, sizeof(xchunk), true, &fault_st, &fault_addr);
                        if (hdr_ok && need <= csz) {
                            if (c_size & XH_VBLK) {
                                size_t new_commit = (XVBLK_OFF + need + XFENCE + 0xFFFu) & ~(size_t)0xFFFu;
                                if (n < old_sz && new_commit < XVBLK_OFF + csz + XFENCE)
                                    hdr_ok = mem_probe_fault((uint8_t *)c - XVBLK_OFF + new_commit - XFENCE, sizeof(xchunk), true, &fault_st, &fault_addr);
                            } else if (csz <= XFIXED_MAX && csz - need >= XMIN) {
                                hdr_ok = mem_probe_fault((const uint8_t *)c + need, XMIN, true, &fault_st, &fault_addr) &&
                                         mem_probe_fault((const uint8_t *)c + csz - sizeof(size_t), sizeof(size_t), true, &fault_st, &fault_addr);
                            }
                        }
                        if (!hdr_ok) {
                            fault_write = true;
                        } else if (heap_resize_in_place(old, n, !in_place)) {
                            if (z && !mem_zero_grown(old, old_sz, n, &fault_st, &fault_addr)) {
                                fault_write = true;
                                tt_heap_resize_in_place(old, old_sz);
                            } else resized_in_place = true;
                        } else if (in_place) {
                            err = ERROR_NOT_ENOUGH_MEMORY;
                        } else {
                            need_alloc = true;
                        }
                    }
                } else {
                    old_sz = malloc_usable_size(old);
                    if (in_place) err = ERROR_NOT_ENOUGH_MEMORY;
                    else need_alloc = true;
                }
            }

            if (need_alloc && !fault_st) {
                size_t cp = old ? (old_sz < n ? old_sz : n) : 0;
                if (cp && !mem_probe_fault(old, cp, false, &fault_st, &fault_addr))
                    fault_write = false;
                if (!fault_st && np && np_for == old_sz) {
                    /* (another thread may have protected it since it was looked at: a fault of the program's) */
                    size_t done = 0;
                    tt_peek_fault_vm = 0;
                    moved = !cp || tt_poke_copy(np, old, cp, &done);
                    if (!moved) { fault_st = mem_fault_status(); fault_addr = (const uint8_t *)old + done; }
                }
            }

            bool wake_idle = false;
            {
                tt::ScopedFastWrLock lk(mem_handle_lock);
                m = mem_from_handle(h);
                if (m) {
                    m->flags &= ~MEM_BUSY;
                    __atomic_fetch_add(&mem_idle_gen, 1u, __ATOMIC_SEQ_CST);
                    wake_idle = __atomic_load_n(&mem_idle_waiters, __ATOMIC_SEQ_CST) != 0;
                    if (moved) {
                        if (old) { moved_from = old; moved_to = np; free_after = old; }
                        mem_set_ptr(m, np);
                        np = NULL;
                        m->flags &= ~MEM_DISCARDED;
                        ret = h;
                    } else if (resized_in_place) {
                        m->flags &= ~MEM_DISCARDED;
                        ret = h;
                    }
                } else {
                    moved = true;
                    if (!fault_st) err = ERROR_INVALID_HANDLE;
                }
            }
            if (wake_idle) syscall(SYS_futex, &mem_idle_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
            tt_nosuspend_leave();

            if (np) { tt_heap_free(np); np = NULL; }
            if (need_alloc && !fault_st && !moved) {   /* now that nobody waits for this thread: a block, zero where it has to be, and again */
                np = heap_alloc_moveable_backing(n, !old && zero, xh_room(old ? old_sz : n, n));
                np_for = old_sz;
                if (np && old && z) heap_zero_grown(np, old_sz, n);
                if (np) continue;
                err = ERROR_NOT_ENOUGH_MEMORY;
                break;
            }
            if (moved_from) heap_user_info_moved(moved_from, moved_to);
            if (free_after) tt_heap_free(free_after);
            if (fault_st) {
                ULONG_PTR info[2] = { fault_write ? 1u : 0u, (ULONG_PTR)fault_addr };
                tt_RaiseException((DWORD)fault_st, 0, 2, info);
                continue;
            }
            break;
        }
        if (np) tt_heap_free(np);
    } else if (!mem_fixed_valid(h)) {
        size_t w;
        err = (mem_ptr_shaped(h) && ((uintptr_t)h < 2 * sizeof(size_t) || !tt_peek_word((const size_t *)h - 1, &w)))
            ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_HANDLE;
    } else if (f & LMEM_MODIFY_) ret = h;
    else if (f & LMEM_DISCARDABLE_) err = ERROR_INVALID_PARAMETER;
    else if (heap_classify(h) == HEAP_OURS) {
        /* Windows LFH fixed blocks never resize in place: fail without LMEM_MOVEABLE, always relocate with it. */
        if (!(f & LMEM_MOVEABLE_)) err = ERROR_NOT_ENOUGH_MEMORY;
        else {
            size_t old_sz = ((const size_t *)h)[-2];
            void *np = heap_alloc(n, false);
            if (!np) err = ERROR_NOT_ENOUGH_MEMORY;
            else {
                size_t cp = old_sz < n ? old_sz : n;
                if (cp) memcpy(np, h, cp);
                if (zero || tt_proton_heap_zero) heap_zero_grown(np, old_sz, n);
                heap_user_info_moved(h, np);
                tt_heap_free(h);
                ret = np;
            }
        }
    } else if (!(ret = mem_block_realloc(h, n, zero, !(f & LMEM_MOVEABLE_)))) err = ERROR_NOT_ENOUGH_MEMORY;
    if (!ret) tt_set_last_error(err);
    return ret;
}
/* LocalFlags / GlobalFlags: the lock count and the discard state of a moveable handle, 0 for a
 * fixed block */
static WINAPI TT_NOSP UINT mem_flags(void *h)
{
    if (!mem_handle_shaped(h)) {
        if (mem_fixed_valid(h)) return 0;
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return GMEM_INVALID_HANDLE_;
    }
    UINT r = GMEM_INVALID_HANDLE_;
    {
        tt::ScopedFastRdLock lk(mem_handle_lock);
        if (mem_entry *m = mem_from_handle(h)) {
            r = __atomic_load_n(&m->lock, __ATOMIC_RELAXED);
            if (m->flags & MEM_DISCARDABLE) r |= GMEM_DISCARDABLE_;
            if (m->flags & MEM_DISCARDED) r |= GMEM_DISCARDED_;
            if (m->flags & MEM_DDESHARE) r |= GMEM_DDESHARE_;
        }
    }
    if (r == GMEM_INVALID_HANDLE_) tt_set_last_error(ERROR_INVALID_HANDLE);
    return r;
}
static WINAPI TT_NOSP UINT tt_GlobalFlags(void *h) { return mem_flags(h); }
static WINAPI TT_NOSP UINT tt_LocalFlags(void *h)
{
    size_t w;
    if (!h || (mem_ptr_shaped(h) && ((uintptr_t)h < 0x10000 || !peek_inline((const size_t *)h - 1, &w)))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return GMEM_INVALID_HANDLE_;
    }
    UINT r = mem_flags(h);
    return r != GMEM_INVALID_HANDLE_ && (r & GMEM_DISCARDABLE_) ? r | LMEM_DISCARDABLE_ : r;
}
/* LocalHandle / GlobalHandle: the handle of a block: the moveable handle whose block starts at p
 * (looked up in the block hash), else p itself when it is a fixed block */
static WINAPI TT_NOSP void *mem_handle_lookup(const void *p)
{
    if (!p || !mem_ptr_shaped(p)) return NULL;
    void *uval = NULL; ULONG uflags = 0;
    if (heap_user_info_get_val(p, &uval, &uflags) && (uflags & 0x200u) && uval) return uval;
    void *h;
    {
        tt::ScopedFastRdLock lk(mem_handle_lock);
        mem_entry *m = mem_hash_find(p);
        h = m ? mem_handle_of(m) : NULL;
    }
    if (!h && mem_fixed_valid(p)) h = (void *)p;
    return h;
}
static WINAPI TT_NOSP void *tt_LocalHandle(const void *p)
{
    if (!p) { tt_set_last_error(998 /* ERROR_NOACCESS */); return NULL; }
    if (void *h = mem_handle_lookup(p)) return h;
    size_t w;
    tt_set_last_error((mem_ptr_shaped(p) && ((uintptr_t)p < 2 * sizeof(size_t) || !peek_inline((const size_t *)p - 1, &w))) ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_HANDLE);
    return NULL;
}
static WINAPI TT_NOSP void *tt_GlobalHandle(const void *p)
{
    if (void *h = mem_handle_lookup(p)) return h;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return NULL;
}
/* GlobalAlloc: a fixed block is never empty (LocalAlloc's may be); GMEM_DDESHARE is remembered */
static WINAPI __attribute__((noinline)) void *global_alloc_moveable(UINT f, SIZE_T n)
{
    return local_alloc_moveable(f & 0x0F72u, n, (f & GMEM_DDESHARE_) ? MEM_DDESHARE : 0);
}
extern "C" WINAPI TT_NOSP void *tt_GlobalAlloc(UINT f, SIZE_T n)
{
    if (__builtin_expect(f & ~0x7F72u /* GMEM_VALID_FLAGS */, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (__builtin_expect(f & LMEM_MOVEABLE_, 0)) return global_alloc_moveable(f, n);
    if (!n) n = 1;
    void *p = tt_heap_alloc_ms(n, (f & LMEM_ZEROINIT_) != 0);
    if (__builtin_expect(!p, 0)) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return p;
}
extern "C" WINAPI TT_NOSP void *tt_GlobalFree(void *h) { return tt_LocalFree(h); }
/* GlobalReAlloc: LocalReAlloc, except that a locked block cannot be discarded or made
 * discardable (NULL, no error set), and GMEM_MODIFY | GMEM_MOVEABLE turns a fixed block into a
 * moveable one (a new handle for the same memory) */
static WINAPI __attribute__((noinline, cold)) bool global_realloc_refuse_locked(void *h)
{
    tt::ScopedFastRdLock lk(mem_handle_lock);
    mem_entry *m = mem_from_handle(h);
    return m && __atomic_load_n(&m->lock, __ATOMIC_RELAXED) != 0;
}
static WINAPI __attribute__((noinline, cold)) void *global_realloc_make_moveable(void *h, UINT f)
{
    size_t old_sz = tt_heap_size(h);
    void *nb = heap_alloc_moveable_backing(old_sz, false);
    if (!nb) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (old_sz) memcpy(nb, h, old_sz);
    mem_entry *m;
    {
        tt::ScopedFastWrLock lk(mem_handle_lock);
        m = mem_entry_new();
        if (m) { if (f & LMEM_DISCARDABLE_) m->flags |= MEM_DISCARDABLE; mem_set_ptr(m, nb); }
    }
    if (!m) { tt_heap_free(nb); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    heap_user_info_moved(h, nb);
    tt_heap_free(h);
    return mem_handle_of(m);
}
extern "C" WINAPI TT_NOSP void *tt_GlobalReAlloc(void *h, SIZE_T n, UINT f)
{
    if (__builtin_expect(!(f & LMEM_MODIFY_) && (!n || (f & GMEM_DISCARDABLE_)) && mem_handle_shaped(h), 0) &&
        global_realloc_refuse_locked(h))
        return NULL;
    if (__builtin_expect((f & (LMEM_MOVEABLE_ | LMEM_MODIFY_)) != (LMEM_MOVEABLE_ | LMEM_MODIFY_), 1))
        return tt_LocalReAlloc(h, n, f);
    if (!(h = tt_LocalReAlloc(h, n, f))) return NULL;
    if (!mem_handle_shaped(h)) return global_realloc_make_moveable(h, f);
    return h;
}
extern "C" WINAPI SIZE_T tt_GlobalSize(void *h) { return tt_LocalSize(h); }
/* GlobalLock of a pointer to nowhere sets ERROR_INVALID_HANDLE (LocalLock leaves the last error alone) */
extern "C" WINAPI void *tt_GlobalLock(void *h) { void *p = tt_LocalLock(h); if (!p && h && mem_ptr_shaped(h)) tt_set_last_error(ERROR_INVALID_HANDLE); return p; }
/* GlobalUnlock of a fixed block or invalid moveable handle returns TRUE (keeping ERROR_INVALID_HANDLE on the latter) */
extern "C" WINAPI BOOL tt_GlobalUnlock(void *h)
{
    if (mem_ptr_shaped(h)) return TRUE;
    if (tt_LocalUnlock(h)) return TRUE;
    return tt_get_last_error() == ERROR_INVALID_HANDLE ? TRUE : FALSE;
}
static WINAPI void *tt_GlobalWire(void *h) { return tt_GlobalLock(h); }
static WINAPI BOOL tt_GlobalUnWire(void *h) { return tt_GlobalUnlock(h); }
static WINAPI void tt_GlobalFix(void *h) { tt_GlobalLock(h); }
static WINAPI void tt_GlobalUnfix(void *h) { tt_GlobalUnlock(h); }
/* Win32 has no movable-memory compaction; returns the same largest-free-block size as HeapCompact(GetProcessHeap(), 0). */
static WINAPI SIZE_T tt_GlobalCompact(DWORD minfree)
{
    HANDLE h = (HANDLE)process_heap();
    if (!h) return 0;
    SIZE_T avail = tt_HeapCompact(h, 0);
    if (minfree > 0 && avail < (SIZE_T)minfree) avail = tt_HeapCompact(h, 0);
    return avail;
}
static WINAPI SIZE_T tt_LocalCompact(UINT minfree)
{
    HANDLE h = (HANDLE)process_heap();
    if (!h) return 0;
    SIZE_T avail = tt_HeapCompact(h, 0);
    if (minfree > 0 && avail < (SIZE_T)minfree) avail = tt_HeapCompact(h, 0);
    return avail;
}
static WINAPI TT_NOSP SIZE_T tt_LocalShrink(void *h, UINT n)
{
    if (h && !mem_handle_shaped(h) && !mem_fixed_valid(h)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    HANDLE heap = (HANDLE)process_heap();
    if (!heap) return 0;
    SIZE_T avail = tt_HeapCompact(heap, 0);
    if (n > 0 && avail < (SIZE_T)n) avail = tt_HeapCompact(heap, 0);
    return avail;
}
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
        mem_handles_rdlock();
        mem_entry *m = mem_from_handle_idle_rd(h);
        if (m && m->ptr) *n = tt_heap_size(m->ptr);
        mem_handles_unlock();
        return m != NULL;
    }
    if (!mem_fixed_valid(h)) return false;
    *n = tt_heap_size(h);
    return true;
}
/* true when p points anywhere into the moveable-handle slab (live, discarded or freed GMEM_MOVEABLE) */
bool tt_global_is_handle_table(const void *p)
{
    const mem_entry *base = __atomic_load_n(&mem_entries, __ATOMIC_ACQUIRE);
    return base && (uintptr_t)p >= (uintptr_t)base && (uintptr_t)p < (uintptr_t)(base + MEM_HANDLES);
}
/* size of a magic-verified HEAP_OURS / HEAP_PRIVATE block without glibc_chunk's heuristic
 * (for callers that also accept arbitrary raw pointers like static/stack/LockResource buffers) */
bool tt_global_owned_size(const void *p, size_t *n)
{
    *n = 0;
    if (!p || !mem_ptr_shaped(p) || (uintptr_t)p < 0x10000) return false;
    size_t w;
    if (!tt_peek_word((const size_t *)p - 1, &w)) return false;
    if (w == heap_magic(p)) return tt_peek_word((const size_t *)p - 2, n);
    if (xh_match_live(p, w)) {
        *n = xh_user_size(p);
        return true;
    }
    return false;
}

/* test hook (TITANIA_TEST_HOOKS=1, test_heap_threads_1440.exe). 0: how often calls took a lock on the heap's small blocks
 * since it was made, 1: how often a thread gave up its cache of a private heap for another heap, 2: how often one looked
 * whether the heaps of its caches are still there (both from the first question on), 3: how many
 * larger chunks this thread keeps, 4: how often one had to wait for it (counted up to 64), 5 and 6: from now on it takes
 * 200 ms to map memory for a heap or to give back the end of a big block, or no longer */
static WINAPI LONGLONG tt_TitaniaHeapTest(HANDLE h, int op)
{
    xheap *x = xheap_lookup(h);
    LONGLONG n = 0;
    if (op == 1 || op == 2) lfh_tc_counts = true;
    if (op == 1 || op == 2) return __atomic_load_n(op == 1 ? &lfh_tc_evictions : &lfh_tc_looks, __ATOMIC_RELAXED);
    if (op == 5 || op == 6) { xh_map_pause = op == 5 ? 200 : 0; return 0; }
    if (!x || (op && op != 3 && op != 4)) return -1;
    if (op == 3) return xtc_p ? xtc_p->nbig : 0;
    if (op == 4) return __atomic_load_n(&x->waits, __ATOMIC_RELAXED);
    if (lfh_state *lfh = __atomic_load_n(&x->lfh, __ATOMIC_ACQUIRE))
        for (lfh_class &c : lfh->cls) { pthread_mutex_lock(&c.lock); n += c.nlocks; pthread_mutex_unlock(&c.lock); }
    return n;
}

typedef struct { DWORD dwLength, dwMemoryLoad; ULONGLONG ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual; } MEMORYSTATUSEX;
static WINAPI BOOL tt_GlobalMemoryStatusEx(MEMORYSTATUSEX *m);
/* GlobalMemoryStatus: SIZE_T fields; 32-bit programs see values above 4 GiB clamped, as on Windows */
typedef struct { DWORD dwLength, dwMemoryLoad; SIZE_T dwTotalPhys, dwAvailPhys, dwTotalPageFile, dwAvailPageFile, dwTotalVirtual, dwAvailVirtual; } MEMORYSTATUS_;
static WINAPI TT_NOSP void tt_GlobalMemoryStatus(MEMORYSTATUS_ *m)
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
    alignas(8) static uint64_t statm;
    if (int fd = tt_proc_kept_fd(&statm, "/proc/self/statm"); fd >= 0) {
        ssize_t n;
        do { n = pread(fd, buf, sizeof buf - 1, 0); } while (n < 0 && errno == EINTR);
        if (n > 0) { buf[n] = 0; pages = strtoul(buf, NULL, 10); }
    }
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
        if (FILE *f = fopen("/proc/self/maps", "re")) {
            std::string line;
            while (tt_getline_str(f, line)) {
                unsigned long a, b;
                if (sscanf(line.c_str(), "%lx-%lx", &a, &b) != 2 || b <= hi) continue;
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
    /* the values GetPerformanceInfo, SystemPerformanceInformation and WMI report: the page file pair is the commit limit
     * and what is left of it (bug: RAM + swap and MemAvailable + free swap, while GetPerformanceInfo's CommitLimit and
     * CommitTotal came from tt_commit_kb: ullAvailPageFile disagreed with CommitLimit - CommitTotal by gigabytes) */
    tt_mem mem; tt_mem_snapshot(&mem);
    ULONGLONG tot = mem.total, avail = mem.avail;
    unsigned long long charge = mem.charge_kb, limit = mem.limit_kb;
    m->dwMemoryLoad = tot >= 100 ? (DWORD)((tot - avail) / (tot / 100)) : 0;
    m->ullTotalPhys = tot; m->ullAvailPhys = avail;
    m->ullTotalPageFile = (ULONGLONG)limit * 1024; m->ullAvailPageFile = (ULONGLONG)(limit - charge) * 1024;
    uintptr_t lo = 0x10000, hi = tt_max_app_address() + 1;
    m->ullTotalVirtual = hi - lo;
    ULONGLONG used = mapped_bytes(lo, hi);
    m->ullAvailVirtual = used < m->ullTotalVirtual ? m->ullTotalVirtual - used : 0;
    m->ullAvailExtendedVirtual = 0;
    return TRUE;
}

TT_EXPORTS("kernel32", k32misc_heap, TT_X(GetProcessHeap), TT_X(HeapCreate), TT_X(HeapDestroy), TT_X(HeapAlloc), TT_X(HeapFree), TT_X(HeapSize),
    TT_X(HeapReAlloc), TT_X(HeapValidate), TT_X(HeapSetInformation), TT_X(HeapQueryInformation), TT_X(HeapCompact), TT_X(GetProcessHeaps), TT_X(HeapLock), TT_X(HeapUnlock),
    TT_X(HeapWalk), /* one function under both names, as on Windows: no wrapper in the hot path */
    { "RtlAllocateHeap", (void *)tt_HeapAlloc }, { "RtlFreeHeap", (void *)tt_HeapFree }, { "RtlReAllocateHeap", (void *)tt_HeapReAlloc },
    { "RtlSizeHeap", (void *)tt_HeapSize }, TT_X(LocalAlloc), TT_X(LocalFree),
    TT_X(LocalReAlloc), TT_X(LocalSize), TT_X(LocalLock), TT_X(LocalUnlock), TT_X(LocalFlags), TT_X(LocalHandle), TT_X(GlobalAlloc), TT_X(GlobalFree),
    TT_X(GlobalReAlloc), TT_X(GlobalSize), TT_X(GlobalLock), TT_X(GlobalUnlock), TT_X(GlobalFlags), TT_X(GlobalHandle), TT_X(GlobalWire),
    TT_X(GlobalUnWire), TT_X(GlobalFix), TT_X(GlobalUnfix), TT_X(GlobalCompact), TT_X(LocalCompact), TT_X(LocalShrink), TT_X(GlobalMemoryStatusEx),
    TT_X(GlobalMemoryStatus), TT_X(TitaniaHeapTest))
TT_EXPORTS("ntdll", k32misc_heap_nt,
    TT_X(RtlGetProcessHeaps),
    TT_X(RtlCreateHeap), TT_X(RtlDestroyHeap), TT_X(RtlLockHeap), TT_X(RtlUnlockHeap),
    TT_X(RtlCompactHeap), TT_X(RtlValidateHeap), TT_X(RtlWalkHeap),
    TT_X(RtlQueryHeapInformation), TT_X(RtlSetHeapInformation),
    TT_X(RtlGetUserInfoHeap), TT_X(RtlSetUserValueHeap), TT_X(RtlSetUserFlagsHeap))
