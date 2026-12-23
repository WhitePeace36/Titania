#pragma once
/* The one page a process shares with others: a sealed memfd made on first use (kernel32_vm.cpp), handed out once by its
 * handle broker (TT_VM_GEN, never to a lower integrity level) and mapped by the other side for as long as it keeps the
 * process object. It holds the VM generation and the settings another process may read and set. The process itself keeps
 * no second copy, so nobody waits for it: a call works while it is busy or suspended. One layout for both runtimes.
 * Everything is an atomic of its own, and whoever reads checks the range: any process that has the page can write it. */
#include <stddef.h>
#include <stdint.h>
struct tt_proc_page {
    alignas(8) uint64_t vm_gen;      /* the VM generation (kernel32_vm.cpp vm_changed) */
    uint32_t version;                /* TT_PROC_PAGE_VERSION; anything else: use the broker */
    uint32_t prio_class;             /* Win32 value */
    uint32_t base_prio, prio_gen;    /* process base priority; the generation that outdates NT thread priorities */
    uint32_t boost;                  /* bit 0: boost disabled; above: how often it was set (outdates the threads' own) */
    uint32_t page_prio, io_prio;
    uint32_t ws_flags;               /* QUOTA_LIMITS_HARDWS_* */
    alignas(8) uint64_t ws;          /* working-set limits in 4 KiB pages: minimum | maximum << 32 */
    alignas(8) uint64_t throttle;    /* PROCESS_POWER_THROTTLING_STATE: ControlMask | StateMask << 32 */
    uint32_t ws_low;                 /* and the bytes beyond the pages: minimum | maximum << 12 */
    uint32_t bits;                   /* the process's: 32 or 64 */
};
static_assert(offsetof(struct tt_proc_page, version) == 8 && offsetof(struct tt_proc_page, ws) == 40 &&
              offsetof(struct tt_proc_page, throttle) == 48 && offsetof(struct tt_proc_page, ws_low) == 56 && sizeof(struct tt_proc_page) == 64, "one layout for 32 and 64 bits");
constexpr uint32_t TT_PROC_PAGE_VERSION = 2;
extern tt_proc_page *tt_proc_page_ptr;                /* atomic, NULL until first used */
[[gnu::noinline, gnu::cold]] tt_proc_page *tt_proc_page_make(void);
static inline tt_proc_page *tt_proc_page_self(void)   /* never NULL */
{
    tt_proc_page *p = __atomic_load_n(&tt_proc_page_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? p : tt_proc_page_make();
}
/* process pid's page through its object o (hold a reference while you use it), NULL: it does not answer or has none */
struct tt_object;
tt_proc_page *tt_proc_page_of(struct tt_object *o, int pid);
/* NtSet/NtQueryInformationProcess 1, 5, 18, 22, 33, 39 and 77 on a page (d: tt_process_info_serve); il: the caller's level */
enum { TT_MT_BOOST = 103 };   /* tt_thread_op_by_id, beside TT_MT_*: a thread's priority boost; arg 0: *out = disabled, 2 | disabled: set */
int32_t tt_proc_page_info(tt_proc_page *p, bool set, int cls, uint8_t *d, uint32_t il);
