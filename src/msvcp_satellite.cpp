/*
 * The satellite DLLs of msvcp140 (x86-64), fallback builtins in the msvcp140 group:
 *   - msvcp140_1: std::pmr's new_delete_resource (aligned and unaligned), null_memory_resource and
 *     the process-wide default resource;
 *   - msvcp140_atomic_wait: std::atomic<T>::wait/notify (WaitOnAddress for 1/2/4/8-byte objects, a
 *     table of waiter lists for the rest), the lock table of non-lock-free atomics and
 *     atomic<shared_ptr>, 128-bit compare-exchange, and the thread pool and wait helpers of the
 *     parallel algorithms.
 * msvcp140_codecvt_ids lives with the locale code (src/msvcp_locale.cpp).
 */
#ifdef __x86_64__
#include "msvcp.h"

using namespace msvcp;

namespace {
template <class F> F k32(const char *n) { return api<F>("kernel32", n); }
}
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_bad_alloc(void *obj, ULONG_PTR, ULONG_PTR);

/* ------------------------------------------------------------------ msvcp140_1: memory resources */
namespace {
struct memory_resource { const void *vptr; };
/* aligned blocks keep the heap pointer in front of them */
void *aligned_alloc_(size_t bytes, size_t align)
{
    if (align <= 16) return tt_heap_alloc(bytes ? bytes : 1, false);
    if (align & (align - 1)) return nullptr;
    char *raw = (char *)tt_heap_alloc(bytes + align + sizeof(void *), false);
    if (!raw) return nullptr;
    char *p = (char *)(((ULONG_PTR)raw + sizeof(void *) + align - 1) & ~(ULONG_PTR)(align - 1));
    ((void **)p)[-1] = raw;
    return p;
}
void aligned_free_(void *p, size_t align)
{
    if (!p) return;
    tt_heap_free(align <= 16 ? p : ((void **)p)[-1]);
}
WINAPI void *res_vdtor(memory_resource *r, unsigned) { return r; }
extern "C" WINAPI void *tt_msvcp_aligned_do_allocate(memory_resource *, size_t bytes, size_t align)
{
    void *p = aligned_alloc_(bytes, align);
    if (!p) throw_later(tt_msvcp_build_bad_alloc, 0, 0);
    return p;
}
WINAPI void aligned_do_deallocate(memory_resource *, void *p, size_t bytes, size_t align) { (void)bytes; aligned_free_(p, align); }
/* the unaligned resource ignores the alignment beyond what the heap gives */
extern "C" WINAPI void *tt_msvcp_unaligned_do_allocate(memory_resource *r, size_t bytes, size_t align) { (void)align; return tt_msvcp_aligned_do_allocate(r, bytes, 16); }
WINAPI void unaligned_do_deallocate(memory_resource *, void *p, size_t bytes, size_t align) { (void)bytes; (void)align; tt_heap_free(p); }
WINAPI void null_do_deallocate(memory_resource *, void *, size_t, size_t) {}
WINAPI bool res_is_equal(const memory_resource *a, const memory_resource *b) { return a == b; }
} // namespace
MSVCP_GUARDED(tt_msvcp_aligned_alloc_entry, tt_msvcp_aligned_do_allocate)
MSVCP_GUARDED(tt_msvcp_unaligned_alloc_entry, tt_msvcp_unaligned_do_allocate)
MSVCP_THROWER(tt_msvcp_null_alloc_entry, tt_msvcp_build_bad_alloc)

static const void *aligned_vtable[5] = { nullptr, (const void *)res_vdtor, (const void *)tt_msvcp_aligned_alloc_entry, (const void *)aligned_do_deallocate, (const void *)res_is_equal };
static const void *unaligned_vtable[5] = { nullptr, (const void *)res_vdtor, (const void *)tt_msvcp_unaligned_alloc_entry, (const void *)unaligned_do_deallocate, (const void *)res_is_equal };
static const void *null_vtable[5] = { nullptr, (const void *)res_vdtor, (const void *)tt_msvcp_null_alloc_entry, (const void *)null_do_deallocate, (const void *)res_is_equal };
namespace msvcp {
rtti_class rtti_memory_resource = { ".?AVmemory_resource@pmr@std@@", nullptr, sizeof(memory_resource), nullptr, nullptr, nullptr };
rtti_class rtti_aligned_resource = { ".?AV_Aligned_new_delete_resource_impl@pmr@std@@", &rtti_memory_resource, sizeof(memory_resource), nullptr, nullptr, aligned_vtable };
rtti_class rtti_unaligned_resource = { ".?AV_Unaligned_new_delete_resource_impl@pmr@std@@", &rtti_memory_resource, sizeof(memory_resource), nullptr, nullptr, unaligned_vtable };
rtti_class rtti_null_resource = { ".?AV_Null_resource@?1??null_memory_resource@pmr@std@@YAPEAVmemory_resource@23@XZ", &rtti_memory_resource, sizeof(memory_resource), nullptr, nullptr, null_vtable };
}
MSVCP_RTTI(rtti_memory_resource) MSVCP_RTTI(rtti_aligned_resource) MSVCP_RTTI(rtti_unaligned_resource) MSVCP_RTTI(rtti_null_resource)
static memory_resource aligned_resource = { &aligned_vtable[1] }, unaligned_resource = { &unaligned_vtable[1] }, null_resource = { &null_vtable[1] };
static memory_resource *default_resource;          /* null: the new_delete resource of the caller's kind */

static WINAPI memory_resource *tt_Aligned_new_delete_resource(void) { init(); return &aligned_resource; }
static WINAPI memory_resource *tt_Unaligned_new_delete_resource(void) { init(); return &unaligned_resource; }
static WINAPI memory_resource *tt_null_memory_resource(void) { init(); return &null_resource; }
static WINAPI memory_resource *tt_Aligned_get_default_resource(void)
{
    memory_resource *r = __atomic_load_n(&default_resource, __ATOMIC_ACQUIRE);
    return r ? r : tt_Aligned_new_delete_resource();
}
static WINAPI memory_resource *tt_Unaligned_get_default_resource(void)
{
    memory_resource *r = __atomic_load_n(&default_resource, __ATOMIC_ACQUIRE);
    return r ? r : tt_Unaligned_new_delete_resource();
}
static WINAPI memory_resource *tt_Aligned_set_default_resource(memory_resource *r)
{
    memory_resource *old = __atomic_exchange_n(&default_resource, r, __ATOMIC_ACQ_REL);
    return old ? old : tt_Aligned_new_delete_resource();
}
static WINAPI memory_resource *tt_Unaligned_set_default_resource(memory_resource *r)
{
    memory_resource *old = __atomic_exchange_n(&default_resource, r, __ATOMIC_ACQ_REL);
    return old ? old : tt_Unaligned_new_delete_resource();
}

/* ------------------------------------------------------------------ msvcp140_atomic_wait */
namespace {
typedef bool (WINAPI *equal_cb)(const void *storage, void *comparand, size_t size, void *param);
constexpr unsigned long long NO_DEADLINE = ~0ull;
constexpr DWORD NO_TIMEOUT = 0xFFFFFFFF;
/* waiter lists for objects WaitOnAddress cannot watch, and the lock tables: hashed by address */
struct wait_slot { void *srw; void *cv; };
wait_slot wait_table[64];
void *mutex_table[64];
inline size_t slot_of(const void *p) { ULONG_PTR v = (ULONG_PTR)p; return (v >> 4 ^ v >> 10) & 63; }
} // namespace

static WINAPI BOOL tt___std_atomic_wait_direct(const void *storage, void *comparand, size_t size, DWORD timeout)
{
    return k32<BOOL (WINAPI *)(volatile void *, void *, size_t, DWORD)>("WaitOnAddress")((volatile void *)storage, comparand, size, timeout);
}
static WINAPI void tt___std_atomic_notify_one_direct(const void *storage) { k32<void (WINAPI *)(void *)>("WakeByAddressSingle")((void *)storage); }
static WINAPI void tt___std_atomic_notify_all_direct(const void *storage) { k32<void (WINAPI *)(void *)>("WakeByAddressAll")((void *)storage); }
/* TRUE once the value differs (or a notification arrived); FALSE with ERROR_TIMEOUT */
static WINAPI BOOL tt___std_atomic_wait_indirect(const void *storage, void *comparand, size_t size, void *param, equal_cb equal, DWORD timeout)
{
    wait_slot &s = wait_table[slot_of(storage)];
    k32<void (WINAPI *)(void *)>("AcquireSRWLockExclusive")(&s.srw);
    BOOL r = TRUE;
    if (equal(storage, comparand, size, param)) {
        r = k32<BOOL (WINAPI *)(void *, void *, DWORD, ULONG)>("SleepConditionVariableSRW")(&s.cv, &s.srw, timeout, 0);
        if (!r) tt_set_last_error(1460 /* ERROR_TIMEOUT */);
    }
    k32<void (WINAPI *)(void *)>("ReleaseSRWLockExclusive")(&s.srw);
    return r;
}
/* several addresses share a list: wake them all, each re-checks its value */
static WINAPI void tt___std_atomic_notify_all_indirect(const void *storage)
{
    wait_slot &s = wait_table[slot_of(storage)];
    k32<void (WINAPI *)(void *)>("AcquireSRWLockExclusive")(&s.srw);
    k32<void (WINAPI *)(void *)>("WakeAllConditionVariable")(&s.cv);
    k32<void (WINAPI *)(void *)>("ReleaseSRWLockExclusive")(&s.srw);
}
static WINAPI void tt___std_atomic_notify_one_indirect(const void *storage) { tt___std_atomic_notify_all_indirect(storage); }
static WINAPI DWORD tt___std_atomic_set_api_level(DWORD level) { (void)level; return 3; /* __has_wait_on_address */ }
static WINAPI unsigned long long tt___std_atomic_wait_get_deadline(unsigned long long timeout)
{
    if (timeout == NO_TIMEOUT) return NO_DEADLINE;
    return k32<unsigned long long (WINAPI *)(void)>("GetTickCount64")() + timeout;
}
static WINAPI DWORD tt___std_atomic_wait_get_remaining_timeout(unsigned long long deadline)
{
    if (deadline == NO_DEADLINE) return NO_TIMEOUT;
    unsigned long long now = k32<unsigned long long (WINAPI *)(void)>("GetTickCount64")();
    if (now >= deadline) return 0;
    unsigned long long left = deadline - now;
    return left >= NO_TIMEOUT ? NO_TIMEOUT - 1 : (DWORD)left;
}
static WINAPI bool tt___std_atomic_has_cmpxchg16b(void) { return true; }
/* _InterlockedCompareExchange128: the old value comes back in *comparand */
static WINAPI unsigned char tt___std_atomic_compare_exchange_128(long long *dest, long long high, long long low, long long *comparand)
{
    unsigned __int128 expected = (unsigned __int128)(unsigned long long)comparand[0] | (unsigned __int128)(unsigned long long)comparand[1] << 64;
    unsigned __int128 desired = (unsigned __int128)(unsigned long long)low | (unsigned __int128)(unsigned long long)high << 64;
    /* __sync_* is an inline lock cmpxchg16b with -mcx16 on every GCC; __atomic_*_n on 16 bytes is a
       libatomic call on older GCC (Ubuntu 24.04's GCC 13 needs -latomic) */
    unsigned __int128 old = __sync_val_compare_and_swap((unsigned __int128 *)dest, expected, desired);
    bool ok = old == expected;
    comparand[0] = (long long)(unsigned long long)old;
    comparand[1] = (long long)(unsigned long long)(old >> 64);
    return ok;
}
static WINAPI void *tt___std_atomic_get_mutex(const void *key) { return &mutex_table[slot_of(key)]; }   /* an SRWLOCK */
static WINAPI void tt___std_acquire_shared_mutex_for_instance(void *p) { k32<void (WINAPI *)(void *)>("AcquireSRWLockExclusive")(&mutex_table[slot_of(p)]); }
static WINAPI void tt___std_release_shared_mutex_for_instance(void *p) { k32<void (WINAPI *)(void *)>("ReleaseSRWLockExclusive")(&mutex_table[slot_of(p)]); }
static WINAPI void tt___std_execution_wait_on_uchar(const volatile unsigned char *addr, unsigned char compare)
{
    k32<BOOL (WINAPI *)(volatile void *, void *, size_t, DWORD)>("WaitOnAddress")((volatile void *)addr, &compare, 1, INFINITE);
}
static WINAPI void tt___std_execution_wake_by_address_all(const volatile void *addr) { k32<void (WINAPI *)(void *)>("WakeByAddressAll")((void *)addr); }
/* the parallel algorithms' thread pool */
static WINAPI void *tt___std_create_threadpool_work(void *cb, void *ctx, void *env) { return k32<void *(WINAPI *)(void *, void *, void *)>("CreateThreadpoolWork")(cb, ctx, env); }
static WINAPI void tt___std_submit_threadpool_work(void *w) { k32<void (WINAPI *)(void *)>("SubmitThreadpoolWork")(w); }
static WINAPI void tt___std_bulk_submit_threadpool_work(void *w, size_t n)
{
    auto submit = k32<void (WINAPI *)(void *)>("SubmitThreadpoolWork");
    while (n--) submit(w);
}
static WINAPI void tt___std_close_threadpool_work(void *w) { k32<void (WINAPI *)(void *)>("CloseThreadpoolWork")(w); }
static WINAPI void tt___std_wait_for_threadpool_work_callbacks(void *w, BOOL cancel) { k32<void (WINAPI *)(void *, BOOL)>("WaitForThreadpoolWorkCallbacks")(w, cancel); }
static WINAPI unsigned tt___std_parallel_algorithms_hw_threads(void) { return (unsigned)tt_ncpus(); }
static WINAPI void *tt___std_calloc_crt(size_t count, size_t size)
{
    if (size && count > (size_t)-1 / size) return nullptr;
    return tt_heap_alloc(count * size != 0 ? count * size : 1, true);
}
static WINAPI void tt___std_free_crt(void *p) { tt_heap_free(p); }

TT_EXPORTS("msvcp140_1", msvcp140_1,
    { "_Aligned_new_delete_resource", (void *)tt_Aligned_new_delete_resource }, { "_Unaligned_new_delete_resource", (void *)tt_Unaligned_new_delete_resource },
    { "_Aligned_get_default_resource", (void *)tt_Aligned_get_default_resource },
    { "_Unaligned_get_default_resource", (void *)tt_Unaligned_get_default_resource }, { "_Aligned_set_default_resource", (void *)tt_Aligned_set_default_resource },
    { "_Unaligned_set_default_resource", (void *)tt_Unaligned_set_default_resource },
    TT_X(null_memory_resource))
TT_EXPORTS("msvcp140_atomic_wait", msvcp140_atomic_wait,
    TT_X(__std_atomic_wait_direct), TT_X(__std_atomic_notify_one_direct), TT_X(__std_atomic_notify_all_direct),
    TT_X(__std_atomic_wait_indirect), TT_X(__std_atomic_notify_one_indirect), TT_X(__std_atomic_notify_all_indirect),
    TT_X(__std_atomic_set_api_level), TT_X(__std_atomic_wait_get_deadline), TT_X(__std_atomic_wait_get_remaining_timeout),
    TT_X(__std_atomic_has_cmpxchg16b), TT_X(__std_atomic_compare_exchange_128), TT_X(__std_atomic_get_mutex),
    TT_X(__std_acquire_shared_mutex_for_instance), TT_X(__std_release_shared_mutex_for_instance),
    TT_X(__std_execution_wait_on_uchar), TT_X(__std_execution_wake_by_address_all),
    TT_X(__std_create_threadpool_work), TT_X(__std_submit_threadpool_work), TT_X(__std_bulk_submit_threadpool_work),
    TT_X(__std_close_threadpool_work), TT_X(__std_wait_for_threadpool_work_callbacks), TT_X(__std_parallel_algorithms_hw_threads),
    TT_X(__std_calloc_crt), TT_X(__std_free_crt))
#endif
