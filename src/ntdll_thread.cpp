/*
 * ntdll's thread and process calls (tests/process.c):
 *
 *   threads    NtCreateThreadEx (suspended, PS_ATTRIBUTE_CLIENT_ID/TEB_ADDRESS outputs),
 *              RtlCreateUserThread, NtOpenThread, NtSuspendThread/NtResumeThread (previous
 *              counts), NtTerminateThread (NULL: the calling thread), NtGet/SetContextThread,
 *              NtQueueApcThread(Ex) (three-argument APCs), NtTestAlert, QueueUserAPC2
 *   process    NtTerminateProcess, RtlExitUserProcess, RtlIsCurrentProcess/Thread,
 *              RtlGetCurrentPeb, NtGetCurrentProcessorNumber, NtGetTickCount,
 *              NtFlushProcessWriteBuffers
 *   tokens     NtOpenProcessToken(Ex), NtOpenThreadToken(Ex)
 * Other processes: what kernel32 can do for them (CreateProcess children), else
 * STATUS_ACCESS_DENIED as CreateRemoteThread gives.
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/handle_rights.h"
#include "util/sa_copy.h"
#include "util/win_id.h"
#include "proclist.h"
#include "nt_internal.h"
#include "remote_thread.h"
#include <algorithm>
#include <sched.h>
#include <string>
#include <unistd.h>
#include <vector>

extern HANDLE tt_rthread_open_access(DWORD pid, DWORD tid, DWORD access, bool inherit = false, const void *sa = nullptr);
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
extern HANDLE tt_thread_create_nt(SIZE_T commit, SIZE_T reserve, ULONG zero_bits,
                                  DWORD (WINAPI *start)(void *), void *arg, DWORD flags,
                                  DWORD *tid, DWORD *err, NTSTATUS *nt_err,
                                  const void *sa, bool inherit, DWORD handle_access,
                                  bool hide_dbg, uint16_t teb_bits, void **teb_out);
extern tt_object *tt_thread_object_by_id(DWORD tid);
extern bool tt_open_process_mic(pid_t pid, DWORD *rights, bool max);
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
extern DWORD tt_hbroker_new_thread(pid_t pid, DWORD tid, bool run);
#define TT_NOSP __attribute__((no_stack_protector))

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_NO_MORE_ENTRIES = (NTSTATUS)0x8000001A,
    ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_HANDLE = (NTSTATUS)0xC0000008,
    ST_INVALID_CID = (NTSTATUS)0xC000000B, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017,
    ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024, ST_NO_TOKEN = (NTSTATUS)0xC000007C,
    ST_SUSPEND_COUNT_EXCEEDED = (NTSTATUS)0xC000004A, ST_CANT_OPEN_ANONYMOUS = (NTSTATUS)0xC00000A6, ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB;

#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)
using tt::KeepLastError;

struct OA { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; };
struct CLIENT_ID_ { HANDLE UniqueProcess, UniqueThread; };
struct PS_ATTRIBUTE { ULONG_PTR Attribute; SIZE_T Size; union { ULONG_PTR Value; void *ValuePtr; }; SIZE_T *ReturnLength; };
struct PS_ATTRIBUTE_LIST { SIZE_T TotalLength; PS_ATTRIBUTE Attributes[1]; };

/* a failed kernel32 call -> NTSTATUS */
WINAPI TT_NOSP NTSTATUS last_status(void)
{
    switch (tt_thread_has_teb_ms() ? tt_get_last_error() : 0u) {
    case ERROR_INVALID_HANDLE: return ST_INVALID_HANDLE;
    case ERROR_ACCESS_DENIED: return ST_ACCESS_DENIED;
    case ERROR_INVALID_PARAMETER: return ST_INVALID_PARAMETER;
    case ERROR_NOT_ENOUGH_MEMORY: case 14 /* ERROR_OUTOFMEMORY */: return ST_NO_MEMORY;
    case 31 /* ERROR_GEN_FAILURE */: return (NTSTATUS)0xC0000001u /* STATUS_UNSUCCESSFUL */;
    case 156 /* ERROR_SIGNAL_REFUSED */: return ST_SUSPEND_COUNT_EXCEEDED;
    case 1008 /* ERROR_NO_TOKEN */: return ST_NO_TOKEN;
    case 1347 /* ERROR_CANT_OPEN_ANONYMOUS */: return ST_CANT_OPEN_ANONYMOUS;
    case ERROR_NOT_SUPPORTED: return ST_NOT_SUPPORTED;
    default: return ST_INVALID_HANDLE;
    }
}
/* the thread object of a handle: INVALID_HANDLE / OBJECT_TYPE_MISMATCH (r always non-null on success, including -2) */
WINAPI TT_NOSP NTSTATUS thread_ref(HANDLE h, tt::Ref &r, DWORD *rights = nullptr)
{
    if (rights) *rights = 0;
    LONG_PTR v = (LONG_PTR)h;
    if (v == -1 || v == -4 || v == -5 || v == -6) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc = 0;
    r = tt_ref_rights(h, 0, &acc);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_THREAD) { r = tt::Ref(); return ST_OBJECT_TYPE_MISMATCH; }
    if (rights) *rights = acc;
    return ST_SUCCESS;
}
NTSTATUS process_ref(HANDLE h, tt::Ref &r, bool *is_self, DWORD *rights = nullptr)
{
    *is_self = false;
    DWORD acc = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &acc)) return st;
    if (rights) *rights = acc;
    *is_self = !r || tt_process_is_self(r.get());
    return ST_SUCCESS;
}
bool is_self_process(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    tt::Ref r = tt::handle(h, TT_OBJ_PROCESS);
    return r && tt_process_is_self(r.get());
}

constexpr NTSTATUS ST_INVALID_PARAMETER_MIX = (NTSTATUS)0xC0000030, ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS)0xC0000034,
    ST_UNKNOWN_REVISION = (NTSTATUS)0xC0000058;
} // namespace
struct SD_;
namespace tt_sec { bool probe_sd_read(const SD_ *sd, NTSTATUS *status); }   /* security.cpp */
namespace {
/* OBJECT_ATTRIBUTES as Windows' object manager captures them, with the zero-syscall probes (STATUS_ACCESS_VIOLATION;
 * a consumed PAGE_GUARD: STATUS_GUARD_PAGE_VIOLATION): the structure, the name's UNICODE_STRING and its buffer, and
 * with `create` (ObCreateObject: NtCreateThreadEx) Length == sizeof(OBJECT_ATTRIBUTES) (STATUS_INVALID_PARAMETER),
 * the security descriptor (its SIDs and ACLs; revision 1, else STATUS_UNKNOWN_REVISION) and the quality of service. */
NTSTATUS capture_oa(const OA *oa, tt_oa &out, bool create)
{
    NTSTATUS pst = 0;
    if (!tt_probe_oa(oa, out, &pst, create)) return pst;
    if (!create) return ST_SUCCESS;
    if (const BYTE *sd = (const BYTE *)out.SecurityDescriptor) {
        if (!tt_sec::probe_sd_read((const SD_ *)sd, &pst)) return pst;   /* the header, its SIDs and ACLs */
        BYTE rev = 0;
        if (!tt_probe_peek_copy(&rev, sd, 1)) return ST_ACCESS_VIOLATION;
        if (rev != 1 /* SECURITY_DESCRIPTOR_REVISION */) return ST_UNKNOWN_REVISION;
    }
    if (out.SecurityQualityOfService && !tt_probe_read_range(out.SecurityQualityOfService, 12 /* SECURITY_QUALITY_OF_SERVICE */, &pst))
        return pst;
    return ST_SUCCESS;
}

/* the three-argument APC of NtQueueApcThread on kernel32's one-argument queue */
struct apc3 {
    union {
        void (WINAPI *fn)(ULONG_PTR, ULONG_PTR, ULONG_PTR);
        apc3 *pool_next;
    };
    ULONG_PTR a1, a2, a3;
    tt_object *reserve;
    ULONG flags;
};
constexpr uint32_t APC3_POOL_CAP = 64;
struct Apc3Pool {
    uint32_t lock = 0;
    uint32_t count = 0;
    bool shutting_down = false;
    apc3 *head = nullptr;
    ~Apc3Pool()
    {
        tt_nosuspend_enter();
        while (__atomic_exchange_n(&lock, 1u, __ATOMIC_ACQUIRE) != 0) __builtin_ia32_pause();
        shutting_down = true;
        apc3 *p = head;
        head = nullptr;
        count = 0;
        __atomic_store_n(&lock, 0u, __ATOMIC_RELEASE);
        tt_nosuspend_leave();
        while (p) {
            apc3 *nx = p->pool_next;
            free(p);
            p = nx;
        }
    }
} g_apc3_pool;
WINAPI __attribute__((noinline, cold)) apc3 *apc3_alloc_slow(void)
{
    return (apc3 *)malloc(sizeof(apc3));
}
WINAPI TT_NOSP apc3 *apc3_alloc(void)
{
    tt_nosuspend_enter();
    while (__builtin_expect(__atomic_exchange_n(&g_apc3_pool.lock, 1u, __ATOMIC_ACQUIRE) != 0, 0))
        __builtin_ia32_pause();
    apc3 *a = g_apc3_pool.head;
    if (a) {
        g_apc3_pool.head = a->pool_next;
        g_apc3_pool.count--;
    }
    __atomic_store_n(&g_apc3_pool.lock, 0u, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
    return __builtin_expect(a != nullptr, 1) ? a : apc3_alloc_slow();
}
void apc3_free(apc3 *a)
{
    if (!a) return;
    bool keep = false;
    tt_nosuspend_enter();
    while (__builtin_expect(__atomic_exchange_n(&g_apc3_pool.lock, 1u, __ATOMIC_ACQUIRE) != 0, 0))
        __builtin_ia32_pause();
    if (!g_apc3_pool.shutting_down && g_apc3_pool.count < APC3_POOL_CAP) {
        a->pool_next = g_apc3_pool.head;
        g_apc3_pool.head = a;
        g_apc3_pool.count++;
        keep = true;
    }
    __atomic_store_n(&g_apc3_pool.lock, 0u, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
    if (!keep) free(a);
}
void WINAPI apc3_thunk(ULONG_PTR p)
{
    apc3 a = *(apc3 *)p;
    apc3_free((apc3 *)p);
    if (a.reserve) {
        __atomic_store_n(&a.reserve->nt_busy, 0u, __ATOMIC_RELEASE);
        tt_object_release(a.reserve);
    }
    if (a.flags & 0x00010000u /* QUEUE_USER_APC_CALLBACK_DATA_CONTEXT */) {
        struct { ULONG_PTR Parameter; CONTEXT *ContextRecord; ULONG_PTR Reserved0, Reserved1; } cbd = {};
        alignas(16) CONTEXT cap = {};
        static void *s_cap = nullptr;
        typedef void (WINAPI *cap_t)(CONTEXT *);
        auto pCap = (cap_t)tt_ntdll_hooked(&s_cap, "RtlCaptureContext");
        if (!pCap) {
            static void *s_cap_bi = nullptr;
            pCap = (cap_t)tt_cached_builtin(&s_cap_bi, "ntdll", "RtlCaptureContext");
        }
        if (pCap) pCap(&cap);
        cbd.Parameter = a.a2;
        cbd.ContextRecord = &cap;
        a.fn(a.a1, (ULONG_PTR)&cbd, a.a3);
        return;
    }
    a.fn(a.a1, a.a2, a.a3);
}
void apc3_drop(ULONG_PTR p)
{
    apc3 *a = (apc3 *)p;
    if (a->reserve) {
        __atomic_store_n(&a->reserve->nt_busy, 0u, __ATOMIC_RELEASE);
        tt_object_release(a->reserve);
    }
    apc3_free(a);
}
NTSTATUS create_thread(HANDLE *out, HANDLE process, void *start, void *arg, bool suspended, bool hide_dbg,
                       ULONG nt_flags, bool inherit, bool track_access, DWORD access, SIZE_T stack, SIZE_T max_stack,
                       CLIENT_ID_ *cid_out, void **teb_out, ULONG zero_bits = 0, const void *sa = nullptr /* checked */)
{
    if (!out) return ST_ACCESS_VIOLATION;
    pid_t rpid = 0;
    if (NTSTATUS st = tt_vm_target_nt(process, 0x0002 /* PROCESS_CREATE_THREAD */, &rpid)) return st;
    DWORD ct_flags = ((suspended || hide_dbg) ? 4u /* CREATE_SUSPENDED */ : 0u) |
                     (max_stack ? 0x10000u /* STACK_SIZE_PARAM_IS_A_RESERVATION */ : 0u);
    SIZE_T req_stack = max_stack ? max_stack : stack;
    if (rpid) {
        uint64_t rtid = 0;
        NTSTATUS ntst = 0;
        DWORD rprot = hide_dbg ? 1u : 0u;
        DWORD err = tt_hbroker_vm(rpid, TT_VM_CREATE_THREAD, (uintptr_t)start, (uintptr_t)arg, ct_flags, rprot,
                                  (uint64_t)req_stack, &rtid, NULL, &ntst);
        if (err) {
            return ntst ? ntst :
                   err == ERROR_NOT_SUPPORTED ? ST_NOT_SUPPORTED :
                   err == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED :
                   err == ERROR_INVALID_PARAMETER ? ST_INVALID_PARAMETER : ST_NO_MEMORY;
        }
        HANDLE h = NULL;
        {
            KeepLastError keep;
            h = tt_rthread_open_access((DWORD)rpid, (DWORD)rtid, tt_thread_rights(track_access ? access : 0x1FFFFFu), inherit, sa);
        }
        if (!h) {
            tt_hbroker_new_thread(rpid, (DWORD)rtid, false);
            return ST_NO_MEMORY;
        }
        if (!suspended) {
            tt::Ref pinned = tt::handle(h, TT_OBJ_THREAD);
            if (tt_hbroker_new_thread(rpid, (DWORD)rtid, true)) {   /* (the process is gone, or refuses) */
                KeepLastError keep;
                tt_hbroker_new_thread(rpid, (DWORD)rtid, false);
                if (pinned) tt_handle_close_if(h, pinned.get());
                return ST_ACCESS_DENIED;
            }
        }
        if (cid_out) { cid_out->UniqueProcess = (HANDLE)(ULONG_PTR)tt_win_id(rpid); cid_out->UniqueThread = (HANDLE)(ULONG_PTR)tt_win_id(rtid); }
        if (teb_out) *teb_out = NULL;
        *out = h;
        return ST_SUCCESS;
    }
    DWORD tid = 0, err = 0;
    if (::tt_process_is_terminating()) return (NTSTATUS)0xC000010Au;   /* STATUS_PROCESS_IS_TERMINATING */
    uint16_t teb_bits = 0;
    if (nt_flags & 0x02u /* THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH */) teb_bits |= TEB_STF_SKIP_THREAD_ATTACH;
    if (nt_flags & 0x10u /* THREAD_CREATE_FLAGS_LOADER_WORKER */)      teb_bits |= TEB_STF_LOADER_WORKER;
    if (nt_flags & 0x20u /* THREAD_CREATE_FLAGS_SKIP_LOADER_INIT */)   teb_bits |= TEB_STF_SKIP_LOADER_INIT;
    /* Pass SD, inherit flag, tracked access, hide_dbg, and SameTebFlags directly into tt_thread_create_nt
     * so handle publication is atomic with SD/inherit/access. Pass NULL for tid when caller did not ask
     * for CLIENT_ID so CreateThread(..., NULL) without SD does not stall on the child's startup futex. */
    DWORD local_ct_flags = (suspended ? 4u /* CREATE_SUSPENDED */ : 0u) |
                           (max_stack ? 0x10000u /* STACK_SIZE_PARAM_IS_A_RESERVATION */ : 0u);
    NTSTATUS nt_err = 0;
    HANDLE h = tt_thread_create_nt(stack, max_stack, zero_bits, (DWORD (WINAPI *)(void *))start, arg, local_ct_flags,
                                   cid_out ? &tid : NULL, &err, &nt_err,
                                   sa, inherit, track_access ? tt_thread_rights(access) : 0u, hide_dbg, teb_bits, teb_out);
    if (!h) {
        if (nt_err) return nt_err;
        return err == ERROR_NOT_ENOUGH_MEMORY ? ST_NO_MEMORY :
               err == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED :
               err == ERROR_INVALID_PARAMETER ? ST_INVALID_PARAMETER : ST_NO_MEMORY;
    }
    if (cid_out) { cid_out->UniqueProcess = (HANDLE)(ULONG_PTR)tt_win_id(tt_self_pid()); cid_out->UniqueThread = (HANDLE)(ULONG_PTR)tt_win_id(tid); }
    *out = h;
    return ST_SUCCESS;
}

} // namespace

/* ================================================================== threads */

/* flags: THREAD_CREATE_FLAGS_CREATE_SUSPENDED 1, SKIP_THREAD_ATTACH 2, HIDE_FROM_DEBUGGER 4,
 * ..._LOADER_WORKER 0x10, SKIP_LOADER_INIT 0x20, BYPASS_PROCESS_FREEZE 0x40 */
static WINAPI NTSTATUS nt_create_thread_ex_impl(HANDLE *out, DWORD access, const OA *oa, HANDLE process, void *start, void *arg, ULONG flags,
                                         SIZE_T zero_bits, SIZE_T stack, SIZE_T max_stack, const PS_ATTRIBUTE_LIST *attrs,
                                         bool probe_out, bool probe_oa, bool probe_attr)
{
    (void)zero_bits;
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    } else if (!out) {
        return ST_ACCESS_VIOLATION;
    }
    HANDLE null_h = nullptr;
    if (probe_out) {
        if (!tt_probe_poke_copy(out, &null_h, sizeof null_h)) return ST_ACCESS_VIOLATION;
    } else {
        memcpy(out, &null_h, sizeof null_h);
    }
    if (TT_64 && (flags & ~0x7Fu)) return (NTSTATUS)0xC00000F5u;   /* STATUS_INVALID_PARAMETER_7 */
    ULONG oa_attrs = 0;
    struct { DWORD len; const void *sd; BOOL inherit; } sab = { sizeof sab, nullptr, FALSE };
    const void *sa = nullptr;
    tt_sa_copy own;
    if (oa) {
        if (probe_oa) {
            tt_oa toa;
            if (NTSTATUS st = capture_oa(oa, toa, true)) return st;
            oa_attrs = toa.Attributes;
            if ((sab.sd = toa.SecurityDescriptor)) sa = &sab;   /* bug: the thread's descriptor was neither checked nor kept */
            if (DWORD e = own.check(sa, true)) return tt_sa_status(e, ST_INVALID_PARAMETER);
        } else {
            oa_attrs = oa->Attributes;
        }
    }
    struct out_attr { void *val; SIZE_T *ret; SIZE_T sz; bool is_cid; };
    std::vector<out_attr> outs;
    bool want_cid = false, want_teb = false;
    if (attrs) {
        SIZE_T total_len = 0;
        if (probe_attr) {
            if (!tt_probe_read_val(&attrs->TotalLength, &total_len, &pst)) return pst;
        } else {
            total_len = attrs->TotalLength;
        }
        if (total_len < sizeof(SIZE_T) + sizeof(PS_ATTRIBUTE) ||
            (total_len - sizeof(SIZE_T)) % sizeof(PS_ATTRIBUTE) != 0)
            return ST_INVALID_PARAMETER;
        size_t nattrs = (total_len - sizeof(SIZE_T)) / sizeof(PS_ATTRIBUTE);
        size_t probe_bytes = sizeof(SIZE_T) + nattrs * sizeof(PS_ATTRIBUTE);
        if (probe_attr && !tt_probe_read_range(attrs, probe_bytes, &pst)) return pst;
        for (size_t i = 0; i < nattrs; i++) {
            PS_ATTRIBUTE a{};
            const void *src = (const uint8_t *)attrs + sizeof(SIZE_T) + i * sizeof(PS_ATTRIBUTE);
            if (probe_attr) {
                if (!tt_probe_peek_copy(&a, src, sizeof a)) return ST_ACCESS_VIOLATION;
            } else {
                memcpy(&a, src, sizeof a);
            }
            if (a.Attribute == 0x10003 /* PS_ATTRIBUTE_CLIENT_ID */) {
                if (TT_64 ? (a.Size != sizeof(CLIENT_ID_)) : (a.Size == 0)) return ST_INVALID_PARAMETER;
                SIZE_T cpsz = a.Size < sizeof(CLIENT_ID_) ? a.Size : sizeof(CLIENT_ID_);
                if (probe_attr) {
                    if (!tt_probe_write_range(a.ValuePtr, cpsz, &pst)) return pst;
                    if (a.ReturnLength && !tt_probe_write_range(a.ReturnLength, sizeof(SIZE_T), &pst)) return pst;
                }
                if (!tt::try_vec_grow(outs, outs.size() + 1u)) return ST_NO_MEMORY;
                outs.push_back({ a.ValuePtr, a.ReturnLength, cpsz, true });
                want_cid = true;
            } else if (a.Attribute == 0x10004 /* PS_ATTRIBUTE_TEB_ADDRESS */) {
                if (a.Size != sizeof(void *)) return ST_INVALID_PARAMETER;
                if (probe_attr) {
                    if (!tt_probe_write_range(a.ValuePtr, sizeof(void *), &pst)) return pst;
                    if (a.ReturnLength && !tt_probe_write_range(a.ReturnLength, sizeof(SIZE_T), &pst)) return pst;
                }
                if (!tt::try_vec_grow(outs, outs.size() + 1u)) return ST_NO_MEMORY;
                outs.push_back({ a.ValuePtr, a.ReturnLength, sizeof(void *), false });
                want_teb = true;
            } else {
                /* Reject unknown/non-thread PS_ATTRIBUTE IDs (Win11 26100 -> STATUS_INVALID_PARAMETER). */
                if ((a.Attribute & ~(ULONG_PTR)0x7FFFFu) || !(a.Attribute & 0x10000u /* PS_ATTRIBUTE_THREAD */) ||
                    (a.Attribute & 0xFFFFu) >= 0x20u)
                    return ST_INVALID_PARAMETER;
            }
        }
    }
    if (!TT_64) {
        /* WoW64 validates ProcessHandle before checking invalid CreateFlags bits (bad_proc.{0x80,0x100,allbits}). */
        pid_t rpid_chk = 0;
        if (NTSTATUS st = tt_vm_target_nt(process, 0x0002 /* PROCESS_CREATE_THREAD */, &rpid_chk)) return st;
        if (flags & ~0x7Fu) return (NTSTATUS)0xC00000F5u;   /* STATUS_INVALID_PARAMETER_7 */
    }
    if (probe_out && !access) {
        pid_t rpid_chk = 0;
        if (NTSTATUS st = tt_vm_target_nt(process, 0x0002 /* PROCESS_CREATE_THREAD */, &rpid_chk)) return st;
        return ST_ACCESS_DENIED;
    }
    if ((oa_attrs & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */)) {
        pid_t rpid_chk = 0;
        if (NTSTATUS st = tt_vm_target_nt(process, 0x0002 /* PROCESS_CREATE_THREAD */, &rpid_chk)) return st;
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    }
    HANDLE h = NULL;
    CLIENT_ID_ cid_val = {};
    void *teb_val = NULL;
    NTSTATUS st = create_thread(&h, process, start, arg, (flags & 1) != 0, (flags & 4) != 0, flags,
                                (oa_attrs & 2 /* OBJ_INHERIT */) != 0, true, access, stack, max_stack,
                                want_cid ? &cid_val : NULL, want_teb ? &teb_val : NULL, 0, sa);
    if (__builtin_expect(tt_debug >= 2, 0))
        TT_TRACE("NtCreateThreadEx(start=%p, arg=%p, flags=%#lx) -> %#lx\n", start, arg, (unsigned long)flags, (unsigned long)st);
    if (st) return st;
    tt::Ref hr = tt::handle(h, TT_OBJ_THREAD);
    bool poked = true;
    for (const auto &oa_out : outs) {
        if (oa_out.is_cid) {
            if (!tt_poke_copy(oa_out.val, &cid_val, oa_out.sz)) { poked = false; break; }
            if (oa_out.ret) { SIZE_T sz = oa_out.sz; if (!tt_poke_copy(oa_out.ret, &sz, sizeof sz)) { poked = false; break; } }
        } else {
            if (!tt_poke_copy(oa_out.val, &teb_val, sizeof teb_val)) { poked = false; break; }
            if (oa_out.ret) { SIZE_T sz = sizeof(void *); if (!tt_poke_copy(oa_out.ret, &sz, sizeof sz)) { poked = false; break; } }
        }
    }
    if (poked && !tt_poke_copy(out, &h, sizeof h)) poked = false;
    if (!poked) {
        if (hr) tt_handle_close_if(h, hr.get());
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_NtCreateThreadEx(HANDLE *out, DWORD access, const OA *oa, HANDLE process, void *start, void *arg, ULONG flags,
                                           SIZE_T zero_bits, SIZE_T stack, SIZE_T max_stack, PS_ATTRIBUTE_LIST *attrs)
{
    return nt_create_thread_ex_impl(out, access, oa, process, start, arg, flags, zero_bits, stack, max_stack, attrs, true, true, true);
}
NTSTATUS tt_nt_create_thread_ex_internal(HANDLE *out, DWORD access, const void *oa, HANDLE hp, void *start, void *arg,
                                         ULONG flags, SIZE_T zbits, SIZE_T commit, SIZE_T reserve, const void *attr_list,
                                         bool probe_out, bool probe_oa, bool probe_attr)
{
    return nt_create_thread_ex_impl(out, access, (const OA *)oa, hp, start, arg, flags, zbits, commit, reserve,
                                    (const PS_ATTRIBUTE_LIST *)attr_list, probe_out, probe_oa, probe_attr);
}
static WINAPI NTSTATUS tt_RtlCreateUserThread(HANDLE process, void *sd, BOOLEAN suspended, ULONG zero_bits, SIZE_T max_stack, SIZE_T commit,
                                              void *start, void *arg, HANDLE *out, CLIENT_ID_ *cid)
{
    NTSTATUS pst = 0;
    if (out && !tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (cid && !tt_probe_write_range(cid, sizeof(CLIENT_ID_), &pst)) return pst;
    if (sd && !tt_sec::probe_sd_read((const SD_ *)sd, &pst)) return pst;
    struct { DWORD len; void *sd; BOOL inherit; } sa_ = { sizeof sa_, sd, FALSE };   /* (bug: dropped) */
    const void *sa = sd ? &sa_ : nullptr;
    tt_sa_copy own;
    if (sa) if (DWORD e = own.check(sa, true)) return tt_sa_status(e, ST_INVALID_PARAMETER);
    if (zero_bits) {
        SIZE_T rsz = max_stack ? max_stack : 0x100000u;
        if (commit > rsz) rsz = commit;
        if (rsz > SIZE_MAX - 0xFFFFu) return ST_INVALID_PARAMETER;
        rsz = (rsz + 0xFFFFu) & ~(SIZE_T)0xFFFFu;
        void *probe = nullptr;
        NTSTATUS zst = tt_nt_allocate_virtual_memory_internal(process, &probe, zero_bits, &rsz, 0x2000 /* MEM_RESERVE */, 0x04);
        if (zst) return zst;
        SIZE_T fsz = 0;
        tt_nt_free_virtual_memory_internal(process, &probe, &fsz, 0x8000 /* MEM_RELEASE */);
    }
    HANDLE h = NULL;
    CLIENT_ID_ cid_val = {};
    NTSTATUS st = create_thread(&h, process, start, arg, suspended != 0, false, 0, false, false, 0, commit, max_stack,
                                cid ? &cid_val : NULL, NULL, zero_bits, sa);
    if (st) return st;
    tt::Ref ho = tt::handle(h, TT_OBJ_THREAD);
    if ((cid && !tt_poke_copy(cid, &cid_val, sizeof cid_val)) || (out && !tt_poke_copy(out, &h, sizeof h))) {
        if (ho) tt_handle_close_if(h, ho.get());
        return ST_ACCESS_VIOLATION;
    }
    if (!out && ho) tt_handle_close_if(h, ho.get());
    return ST_SUCCESS;
}
static WINAPI NTSTATUS nt_open_thread_impl(HANDLE *out, DWORD access, const OA *oa, const CLIENT_ID_ *cid, bool probe_out, bool probe_in, void *ra)
{
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
        if (!TT_64) {   /* WoW64 converts the attributes first (a wrong Length keeps *out), then zeroes *out */
            ULONG len = 0;
            if (probe_in && oa && tt_probe_read_val(&oa->Length, &len, &pst) && len != sizeof(OA)) return ST_INVALID_PARAMETER;
            HANDLE zero = NULL;
            if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
        }
    } else if (!out) {
        return ST_ACCESS_VIOLATION;
    }
    CLIENT_ID_ c = {};
    if (cid) {
        if (probe_in) {
            if (!tt_probe_read_val(cid, &c, &pst)) return pst;   /* Windows probes the client id before the attributes */
        } else {
            memcpy(&c, cid, sizeof c);
        }
    }
    ULONG attrs = 0;
    bool named = false, len_ok = true;
    if (oa) {
        if (probe_in) {
            tt_oa toa;
            if (NTSTATUS st = capture_oa(oa, toa, false)) return st;
            attrs = toa.Attributes;
            named = toa.has_name;
            len_ok = tt_oa_header_ok(toa.Length, toa.Attributes);
        } else {
            attrs = oa->Attributes;
            named = oa->ObjectName != nullptr;
            len_ok = tt_oa_header_ok(oa->Length, oa->Attributes);
        }
    } else if (probe_in) {
        return ST_ACCESS_VIOLATION;   /* Windows reads the attributes unconditionally, as in NtOpenProcess */
    }
    /* Windows opens a thread by name or by client id, never both and never neither */
    if (cid && named) return ST_INVALID_PARAMETER_MIX;
    if (named) return len_ok ? ST_OBJECT_NAME_NOT_FOUND : ST_INVALID_PARAMETER;   /* ObOpenObjectByName; threads have no names */
    if (!cid) return oa ? ST_INVALID_PARAMETER_MIX : ST_ACCESS_VIOLATION;
    const DWORD raw_tid = (DWORD)(ULONG_PTR)c.UniqueThread;
    const DWORD tid = tt_linux_id(raw_tid);
    const pid_t self_pid = (pid_t)tt_self_pid();
    tt_object *own = tt_thread_object_by_id(tid);
    pid_t owner = self_pid;
    tt_scope scope = TT_SCOPE_PREFIX;
    if (!own) scope = tt_thread_scope(tid, &owner);
    if (c.UniqueProcess) {   /* both ids (as SystemProcessInformation gives them): the thread must be that process's (bug: another process's never was) */
        if ((ULONG_PTR)c.UniqueProcess > 0xFFFFFFFFu || tt_linux_id((DWORD)(ULONG_PTR)c.UniqueProcess) != owner || (ULONG_PTR)c.UniqueThread > 0xFFFFFFFFu) {
            if (own) tt_object_release(own);
            return ST_INVALID_CID;
        }
    }
    if (!own) {
        if (scope == TT_SCOPE_HOST) return ST_ACCESS_DENIED;
        if (scope == TT_SCOPE_NONE || owner == self_pid) return ST_INVALID_CID;
    }
    KeepLastError keep;
    /* Win11 26100 NtOpenThread access checks: valid CID -> STATUS_PRIVILEGE_NOT_HELD / STATUS_ACCESS_DENIED, invalid CID -> STATUS_INVALID_CID. */
    const bool bad_priv = (access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */);
    DWORD tr = tt_thread_rights(access);
    const bool bad_mask = (tr == TT_PROCESS_ACCESS_TRACKED && !(access & 0x01000000u)) || ((access & ~0xF31FFFFFu) != 0);
    if (bad_priv || bad_mask) {
        if (own) tt_object_release(own);
        return bad_priv ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
    }
    const bool inherit = (attrs & 2) != 0;
    HANDLE h = NULL;
    NTSTATUS st = ST_SUCCESS;
    if (!own) {
        extern bool tt_open_thread_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights);
        extern HANDLE tt_rthread_open_access(DWORD pid, DWORD tid, DWORD access, bool inherit = false, const void *sa = nullptr);
        extern DWORD tt_rthread_open_check(HANDLE h, DWORD desired, DWORD *rights);
        DWORD rights = tr;
        if (access & 0x01000000u) rights = (rights ? rights : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
        const bool max = (access & 0x02000000u /* MAXIMUM_ALLOWED */) != 0;
        DWORD exp_rights = 0;
        if (max) {
            DWORD non_max = access & ~0x02000000u;
            exp_rights = non_max & 0x011FFFFFu;
            if (non_max & 0x80000000u) exp_rights |= 0x00020048u;
            if (non_max & 0x40000000u) exp_rights |= 0x00020437u;
            if (non_max & 0x20000000u) exp_rights |= 0x00121800u;
            if (non_max & 0x10000000u) exp_rights |= 0x001FFFFFu;
        }
        if (tt_access_limited() && !tt_open_thread_mic(owner, &rights, max, exp_rights)) {
            st = ST_ACCESS_DENIED;
        } else {
            h = tt_rthread_open_access((DWORD)owner, tid, rights, inherit, nullptr);
            if (!h) {
                const DWORD e = tt_get_last_error();
                st = e == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED : e == ERROR_NOT_ENOUGH_MEMORY ? ST_NO_MEMORY : ST_INVALID_CID;
            } else {
                tt::Ref pinned = tt::handle(h, TT_OBJ_THREAD);
                const DWORD before = rights;
                if (DWORD e = tt_rthread_open_check(h, access, &rights)) {
                    if (pinned) tt_handle_close_if(h, pinned.get());
                    h = NULL;
                    st = e == 1314 ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
                } else if (rights != before) {
                    tt_handle_set_access(h, rights);
                }
            }
        }
    } else if (!access) {
        tt_object_release(own);
        st = ST_ACCESS_DENIED;
    } else {
        extern DWORD tt_object_open_check(tt_object *o, DWORD desired, DWORD *granted_out);
        extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
        DWORD granted_sd = 0;
        if (DWORD se = tt_object_open_check(own, access, &granted_sd)) {
            tt_object_release(own);
            st = se == 1314 ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
        } else {
            DWORD rights = (access & 0x02000000u) && granted_sd
                ? (granted_sd == 0x001FFFFFu ? 0 : (granted_sd | TT_PROCESS_ACCESS_TRACKED))
                : tr;
            if (!(access & 0x02000000u)) {
                DWORD cur = rights ? (rights & 0x001FFFFFu) : 0x001FFFFFu;
                DWORD stripped = cur & 0x000C0000u & ~granted_sd;
                if (stripped) rights = (cur & ~stripped) | TT_PROCESS_ACCESS_TRACKED;
            }
            if (access & 0x01000000u) rights = (rights ? rights : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
            h = tt_handle_alloc_flags_access(own, inherit ? 1u : 0u, rights);
            if (!h) { tt_object_release(own); st = ST_NO_MEMORY; }
        }
    }
    if (h) {
        tt::Ref ho = tt::handle(h, TT_OBJ_THREAD);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (ho) tt_handle_close_if(h, ho.get());
            st = ST_ACCESS_VIOLATION;
        }
    }
    if (__builtin_expect(tt_debug, 0) && tt_thread_has_teb() && tt_linux_id((DWORD)(ULONG_PTR)c.UniqueThread) == tt_current()->tid)
        TT_TRACE("NtOpenThread(self tid=%u, access=%#x, h=%p) -> %#x from %p\n",
                 (unsigned)(ULONG_PTR)c.UniqueThread, (unsigned)access, h, (unsigned)st,
                 tt_sud_unwrap_caller(ra));
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_NtOpenThread(HANDLE *out, DWORD access, const OA *oa, const CLIENT_ID_ *cid)
{
    return nt_open_thread_impl(out, access, oa, cid, true, true, __builtin_return_address(0));
}
NTSTATUS tt_nt_open_thread_internal(HANDLE *out, DWORD access, const void *oa, const void *cid, bool probe_out)
{
    return nt_open_thread_impl(out, access, (const OA *)oa, (const CLIENT_ID_ *)cid, probe_out, false, __builtin_return_address(0));
}
static WINAPI NTSTATUS tt_NtSuspendThread(HANDLE h, ULONG *prev)
{
    NTSTATUS pst = 0;
    if (prev && !tt_probe_write_range(prev, sizeof(ULONG), &pst)) return pst;
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = thread_ref(h, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x2 /* THREAD_SUSPEND_RESUME */)) {
        if (__builtin_expect(tt_debug, 0))
            TT_TRACE("NtSuspendThread(h=%p, prev=%p) -> STATUS_ACCESS_DENIED from %p\n",
                     h, prev, tt_sud_unwrap_caller(__builtin_return_address(0)));
        return ST_ACCESS_DENIED;
    }
    if (__builtin_expect(tt_debug, 0) && tt_thread_has_teb() && r->u.thread.t == tt_current()) {
        tt_thread *cur = r->u.thread.t;
        void *w32 = __atomic_load_n(&cur->win32_start, __ATOMIC_ACQUIRE);
        void *m_entry = tt_main_module ? tt_main_module->entry : NULL;
        void *ldr_ep = NULL;
        NTSTATUS lpst = 0;
        if (tt_main_module && tt_main_module->ldr)
            tt_probe_read_val(&tt_main_module->ldr->EntryPoint, &ldr_ep, &lpst);
        TT_TRACE("NtSuspendThread(self h=%p, prev=%p, win32_start=%p, main_entry=%p, ldr_ep=%p) from %p\n",
                 h, prev, w32, m_entry, ldr_ep, tt_sud_unwrap_caller(__builtin_return_address(0)));
    }
    extern WINAPI DWORD tt_SuspendThread(HANDLE h);   /* (not looked up by name: strcmp changed the program's xmm0-3, exception.c:10866) */
    KeepLastError keep;
    DWORD n = tt_SuspendThread(h);
    if (n == 0xFFFFFFFF) {
        NTSTATUS err = last_status();
        if (__builtin_expect(tt_debug, 0))
            TT_TRACE("NtSuspendThread(h=%p, prev=%p) -> %#x from %p\n",
                     h, prev, (unsigned)err, tt_sud_unwrap_caller(__builtin_return_address(0)));
        return err;
    }
    if (prev && !tt_poke_copy(prev, &n, sizeof n)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_NtResumeThread(HANDLE h, ULONG *prev)
{
    NTSTATUS pst = 0;
    if (prev && !tt_probe_write_range(prev, sizeof(ULONG), &pst)) return pst;
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = thread_ref(h, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x1002 /* THREAD_SUSPEND_RESUME | THREAD_RESUME */)) return ST_ACCESS_DENIED;
    API(rt, "kernel32", ResumeThread, DWORD (WINAPI *ResumeThread_t)(HANDLE));
    KeepLastError keep;
    DWORD n = rt(h);
    if (n == 0xFFFFFFFF) return last_status();
    if (prev && !tt_poke_copy(prev, &n, sizeof n)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_NtAlertResumeThread(HANDLE h, ULONG *prev)
{
    NTSTATUS pst = 0;
    if (prev && !tt_probe_write_range(prev, sizeof(ULONG), &pst)) return pst;
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = thread_ref(h, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x2 /* THREAD_SUSPEND_RESUME */)) return ST_ACCESS_DENIED;
    if (tt_thread *t = r->u.thread.t; t && !t->finished) {
        extern void tt_sock_apc_kick(tt_thread *t);
        __atomic_store_n(&t->user_alerted, 1, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&t->sock_wait, __ATOMIC_RELAXED) != 0, 0))
            tt_sock_apc_kick(t);
        tt_thread_wake(t);
    }
    API(rt, "kernel32", ResumeThread, DWORD (WINAPI *ResumeThread_t)(HANDLE));
    KeepLastError keep;
    DWORD n = rt(h);
    if (n == 0xFFFFFFFF) return last_status();
    if (prev && !tt_poke_copy(prev, &n, sizeof n)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtGetNextThread(HANDLE process, HANDLE thread, DWORD access, ULONG attrs, ULONG flags, HANDLE *out)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    HANDLE zero = NULL;
    if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;   /* Win11 26100 zeroes *out on entry */
    if (flags || (attrs & ~0x7F2u)) return ST_INVALID_PARAMETER;
    tt::Ref pr; bool self = false; DWORD prights = 0;
    if (NTSTATUS st = process_ref(process, pr, &self, &prights)) return st;
    if (!tt_rights_any(prights, 0x0400 /* PROCESS_QUERY_INFORMATION */))
        return ST_ACCESS_DENIED;
    pid_t pid = self ? (pid_t)tt_self_pid() : pr->u.process.pid;
    if (!self) {
        extern bool tt_spawn_obj_ended(tt_object *o);
        if (tt_spawn_obj_ended(pr.get())) return ST_NO_MORE_ENTRIES;
    }

    bool have_prev = false;
    DWORD prev_tid = 0;
    if (thread) {
        tt::Ref tr;
        if (NTSTATUS st = thread_ref(thread, tr)) return st;
        if (pid == (pid_t)tt_self_pid()) {
            if (!tr->u.thread.t) return ST_INVALID_PARAMETER;   /* remote thread handle for self process */
            prev_tid = (DWORD)tr->u.thread.t->tid;
        } else {
            if (!tr->u.thread.proc || tr->u.thread.proc->u.process.pid != pid) return ST_INVALID_PARAMETER;
            prev_tid = tr->u.thread.tid;
        }
        have_prev = true;
    }
    if (!access) return ST_NO_MORE_ENTRIES;
    extern DWORD tt_object_open_check(tt_object *o, DWORD desired, DWORD *granted_out);
    extern DWORD tt_rthread_open_check(HANDLE h, DWORD desired, DWORD *rights);
    extern bool tt_open_thread_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights);
    if (access & 0x0CE00000u) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */

    std::vector<DWORD> tids;
    if (pid == (pid_t)tt_self_pid()) {
        extern void tt_thread_enum_tids(std::vector<DWORD> &out);
        tt_thread_enum_tids(tids);
    } else {
        uint32_t skip = 0;
        for (;;) {
            tt_rthread_ent page[63];
            uint32_t n = 63;
            if (tt_hbroker_tthread(pid, 0, TT_MT_LIST, skip, nullptr, 0, 0, nullptr, nullptr, page, &n) || !n) break;
            for (uint32_t i = 0; i < n; i++) tids.push_back(page[i].tid);
            skip += n;
            if (n < 63) break;
        }
    }
    std::sort(tids.begin(), tids.end());
    tids.erase(std::unique(tids.begin(), tids.end()), tids.end());

    const bool max = (access & 0x02000000u /* MAXIMUM_ALLOWED */) != 0;
    DWORD exp_rights = 0;
    if (max) {
        DWORD non_max = access & ~0x02000000u;
        exp_rights = non_max & 0x011FFFFFu;
        if (non_max & 0x80000000u) exp_rights |= 0x00020048u;
        if (non_max & 0x40000000u) exp_rights |= 0x00020437u;
        if (non_max & 0x20000000u) exp_rights |= 0x00121800u;
        if (non_max & 0x10000000u) exp_rights |= 0x001FFFFFu;
    }
    KeepLastError keep_err;
    for (DWORD tid : tids) {
        if (have_prev && tid <= prev_tid) continue;
        HANDLE h = NULL;
        if (pid == (pid_t)tt_self_pid()) {
            tt_object *obj = tt_thread_object_by_id(tid);
            if (!obj) continue;   /* exited concurrently (avoid OpenThread cross-process TID reuse) */
            DWORD granted_sd = 0;
            if (DWORD se = tt_object_open_check(obj, access, &granted_sd)) {
                tt_object_release(obj);
                if (se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */) return (NTSTATUS)0xC0000061;
                continue;   /* denied by thread DACL: advance to next thread */
            }
            DWORD granted = max && granted_sd
                ? ((granted_sd & 0x001FFFFFu) == 0x001FFFFFu && !(access & 0x01000000u)
                    ? 0u : ((granted_sd & 0x001FFFFFu) | (access & 0x01000000u) | TT_PROCESS_ACCESS_TRACKED))
                : tt_thread_rights(access);
            if (!max) {
                DWORD cur = granted ? (granted & 0x001FFFFFu) : 0x001FFFFFu;
                DWORD stripped = cur & 0x000C0000u & ~granted_sd;
                if (stripped) granted = (cur & ~stripped) | TT_PROCESS_ACCESS_TRACKED;
            }
            if (!max && (access & 0x01000000u))
                granted = (granted ? granted : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
            h = tt_handle_alloc_flags_access(obj, (attrs & 2 /* OBJ_INHERIT */) ? 1u : 0u, granted);
            if (!h) { tt_object_release(obj); return ST_NO_MEMORY; }
        } else {
            DWORD granted = tt_thread_rights(access);
            if (access & 0x01000000u)
                granted = (granted ? granted : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
            if (tt_access_limited() && !tt_open_thread_mic(pid, &granted, max, exp_rights))
                continue;   /* denied by MIC */
            KeepLastError keep;
            tt_set_last_error(0);
            h = tt_rthread_open_access((DWORD)pid, tid, granted, (attrs & 2 /* OBJ_INHERIT */) != 0, nullptr);
            if (!h) {
                if (tt_get_last_error() == ERROR_NOT_ENOUGH_MEMORY) return ST_NO_MEMORY;
                continue;   /* exited concurrently */
            }
            tt::Ref pinned = tt::handle(h, TT_OBJ_THREAD);
            const DWORD before = granted;
            if (tt_rthread_open_check(h, access, &granted)) {
                if (pinned) tt_handle_close_if(h, pinned.get());
                continue;
            }   /* denied by its descriptor (RUN30 sweep474) */
            if (granted != before) tt_handle_set_access(h, granted);
        }
        tt::Ref ho = tt::handle(h, TT_OBJ_THREAD);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (ho) tt_handle_close_if(h, ho.get());
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    return ST_NO_MORE_ENTRIES;
}

static WINAPI NTSTATUS tt_NtGetNextProcess(HANDLE process, DWORD access, ULONG attrs, ULONG flags, HANDLE *out)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    HANDLE zero = NULL;
    if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;   /* Win11 26100 zeroes *out on entry */
    if ((flags & ~1u) || (attrs & ~0x7F2u)) return ST_INVALID_PARAMETER;
    const bool rev = (flags & 1u) != 0;
    bool have_prev = false;
    DWORD prev_pid = 0;
    if (process) {
        tt::Ref pr; bool self = false;
        if (NTSTATUS st = process_ref(process, pr, &self)) return st;
        prev_pid = self ? tt_self_pid() : (DWORD)pr->u.process.pid;
        have_prev = true;
    }
    if (!access) return ST_NO_MORE_ENTRIES;
    extern bool tt_open_process_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights);
    if (access & 0x0CE00000u) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */

    std::vector<DWORD> pids;
    for (DWORD pid : tt_visible_pids()) pids.push_back(pid);
    std::sort(pids.begin(), pids.end());
    pids.erase(std::unique(pids.begin(), pids.end()), pids.end());
    if (rev) std::reverse(pids.begin(), pids.end());

    const bool max = (access & 0x02000000u /* MAXIMUM_ALLOWED */) != 0;
    DWORD exp_rights = 0;
    if (max) {
        DWORD non_max = access & ~0x02000000u;
        exp_rights = non_max & 0x011FFFFFu;
        if (non_max & 0x80000000u) exp_rights |= TT_PROCESS_GENERIC_READ;
        if (non_max & 0x40000000u) exp_rights |= TT_PROCESS_GENERIC_WRITE;
        if (non_max & 0x20000000u) exp_rights |= TT_PROCESS_GENERIC_EXECUTE;
        if (non_max & 0x10000000u) exp_rights |= 0x001FFFFFu;
    }
    KeepLastError keep;
    const DWORD self_pid = tt_self_pid();
    const bool limited = tt_access_limited();
    const bool need_host_max_check = max && (access & ~(0x02000000u | TT_HOST_PROCESS_RIGHTS)) != 0;
    for (DWORD pid : pids) {
        if (have_prev && (rev ? pid >= prev_pid : pid <= prev_pid)) continue;
        if (!pid || (pid_t)pid == TT_SYSTEM_ID) continue;   /* Idle and System (proclist.cpp): listed, never opened */
        DWORD rights = tt_process_rights(access);
        if (access & 0x01000000u)
            rights = (rights ? rights : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
        bool pass_max = max;
        if (pid == self_pid) {
            if (limited && !tt_open_process_mic((pid_t)pid, &rights, max, exp_rights)) continue;
        } else if (limited || need_host_max_check) {
            tt_scope scope = tt_process_scope(pid);
            if (!scope) continue;
            if (scope == TT_SCOPE_PREFIX && limited && !tt_open_process_mic((pid_t)pid, &rights, max, exp_rights))
                continue;   /* access denied by MIC */
            if (scope == TT_SCOPE_HOST && need_host_max_check) pass_max = false;
        }
        tt_set_last_error(0);
        extern HANDLE tt_spawn_open_access_ex(DWORD pid, DWORD access, bool max, bool inherit);
        HANDLE h = tt_spawn_open_access_ex(pid, rights, pass_max, (attrs & 2 /* OBJ_INHERIT */) != 0);
        if (!h) {
            DWORD le = tt_get_last_error();
            if (le == ERROR_NOT_ENOUGH_MEMORY) return ST_NO_MEMORY;
            if (le == 1314 /* ERROR_PRIVILEGE_NOT_HELD */) return (NTSTATUS)0xC0000061;
            continue;   /* exited concurrently, or it does not grant the access: Windows goes on to the next */
        }
        if (max && exp_rights) {
            DWORD got; tt::Ref pr = tt_ref_rights(h, TT_OBJ_PROCESS, &got);
            if ((got & TT_PROCESS_ACCESS_TRACKED) && (got & exp_rights) != exp_rights) {
                if (pr) tt_handle_close_if(h, pr.get());
                continue;
            }
        }
        tt::Ref pr_out = tt::handle(h, TT_OBJ_PROCESS);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (pr_out) tt_handle_close_if(h, pr_out.get());
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    return ST_NO_MORE_ENTRIES;
}
BOOL tt_thread_terminate(HANDLE h, DWORD code);   /* process_thread.cpp: TerminateThread without its check for threads of a pool */
extern "C" WINAPI void __attribute__((noreturn)) tt_thread_exit_thunk(DWORD code);   /* process.cpp */
bool tt_tp_in_simple_callback(void);   /* threadpool.cpp */
extern bool tt_process_in_exit_process(void);   /* process_thread.cpp */
static WINAPI NTSTATUS tt_NtTerminateThread(HANDLE h, LONG code)
{
    if (h == (HANDLE)(LONG_PTR)-2 && tt_tp_in_simple_callback() && !tt_process_in_exit_process()) {   /* sweep440 dll.*.NtTerminateThread(-2) */
        tt_log("NtTerminateThread in a simple callback of the thread pool: process terminated (STATUS_STACK_BUFFER_OVERRUN)\n");
        tt_exit_process((int)0xC0000409);
    }
    if (!h || h == (HANDLE)(LONG_PTR)-2) tt_thread_exit_thunk((DWORD)code);   /* (not ExitThread: that raises in a thread of a pool) */
    tt::Ref r;
    if (NTSTATUS st = thread_ref(h, r)) return st;
    KeepLastError keep;
    return tt_thread_terminate(h, (DWORD)code) ? ST_SUCCESS : last_status();
}
/* TITANIA_DEBUG=2: which parts of the context a program asks for or sets (ctx: probed) */
static __attribute__((noinline, cold)) void trace_context_flags(const char *fn, HANDLE h, const void *ctx)
{
    DWORD f = 0;
    if (!tt_peek_copy(&f, (const uint8_t *)ctx + offsetof(CONTEXT, ContextFlags), sizeof f)) return;
    tt_log("%s(%p, %p): ContextFlags=%#x\n", fn, h, ctx, (unsigned)f);
    if (fn[2] != 'S' || (f & (CONTEXT_ARCH | 0x10)) != (CONTEXT_ARCH | 0x10)) return;
    CONTEXT c;
    if (!tt_peek_copy(&c, ctx, sizeof c)) return;
    tt_log("%s: Dr0-3 %#llx %#llx %#llx %#llx Dr6 %#llx Dr7 %#llx\n", fn, (unsigned long long)c.Dr0, (unsigned long long)c.Dr1,
           (unsigned long long)c.Dr2, (unsigned long long)c.Dr3, (unsigned long long)c.Dr6, (unsigned long long)c.Dr7);
}
static NTSTATUS nt_get_context_thread_impl(HANDLE h, void *ctx, bool probe_ctx, tt_self_context *self = nullptr)
{
    if (probe_ctx) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_aligned(ctx, sizeof(CONTEXT), TT_64 ? 16 : 4, &pst)) return pst;
        if (__builtin_expect(tt_debug >= 2, 0)) trace_context_flags("NtGetContextThread", h, ctx);
    } else if (!ctx) {
        return ST_ACCESS_VIOLATION;
    }
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = thread_ref(h, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x8 /* THREAD_GET_CONTEXT */)) return ST_ACCESS_DENIED;
    CONTEXT local;
    if (!tt_peek_copy(&local, ctx, sizeof local)) return ST_ACCESS_VIOLATION;
    KeepLastError keep;
    tt_ymm y; y.state = 0;   /* CONTEXT_XSTATE: the YMM upper halves into the XSTATE behind the caller's context */
    bool xs = (local.ContextFlags & (CONTEXT_ARCH | 0x40)) == (CONTEXT_ARCH | 0x40) && (tt_xstate_flags() & TT_XS_AVX);
    if (!tt_thread_context(h, &local, false, self, xs ? &y : nullptr)) return last_status();
    if (!tt_poke_copy(ctx, &local, sizeof local)) return ST_ACCESS_VIOLATION;
    return xs ? tt_xstate_get((CONTEXT *)ctx, y.state ? y.h : nullptr) : ST_SUCCESS;
}
NTSTATUS tt_nt_get_context_thread_internal(HANDLE ht, CONTEXT *ctx)
{
    return nt_get_context_thread_impl(ht, ctx, false);
}
static NTSTATUS nt_set_context_thread_impl(HANDLE h, const void *ctx, bool probe_ctx, tt_self_context *self = nullptr)
{
    if (probe_ctx) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_aligned(ctx, sizeof(CONTEXT), TT_64 ? 16 : 4, &pst)) return pst;
        if (__builtin_expect(tt_debug >= 2, 0)) trace_context_flags("NtSetContextThread", h, ctx);
    } else if (!ctx) {
        return ST_ACCESS_VIOLATION;
    }
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = thread_ref(h, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x10 /* THREAD_SET_CONTEXT */)) return ST_ACCESS_DENIED;
    tt_ymm y;   /* CONTEXT_XSTATE with AVX in its Mask: the YMM upper halves to load (checked before anything applies) */
    NTSTATUS xst;
    y.state = tt_xstate_ymm_in((const CONTEXT *)ctx, y.h, &xst) != nullptr;
    if (xst) return xst;
    CONTEXT local;
    if (!tt_peek_copy(&local, ctx, sizeof local)) return ST_ACCESS_VIOLATION;
    KeepLastError keep;
#ifdef __x86_64__
    /* 64-bit NtSetContextThread targeting a 32-bit WOW64 remote thread: narrow to WOW64_CONTEXT */
    if (!r->u.thread.t && tt_thread_obj_remote(r.get()) &&
        (r->u.thread.byid ? (r->u.thread.machine == 0x14Cu)
                          : (r->u.thread.proc && __atomic_load_n(&r->u.thread.proc->u.process.wow64, __ATOMIC_ACQUIRE) == 2))) {
        struct WOW64_FLOATING_SAVE_AREA_ { DWORD ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector; BYTE RegisterArea[80]; DWORD Cr0NpxState; };
        struct WOW64_CONTEXT_ {
            DWORD ContextFlags;
            DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
            WOW64_FLOATING_SAVE_AREA_ FloatSave;
            DWORD SegGs, SegFs, SegEs, SegDs;
            DWORD Edi, Esi, Ebx, Edx, Ecx, Eax;
            DWORD Ebp, Eip, SegCs, EFlags, Esp, SegSs;
            BYTE ExtendedRegisters[512];
        };
        static_assert(sizeof(WOW64_CONTEXT_) == 0x2CC, "WOW64_CONTEXT ABI");
        DWORD f = local.ContextFlags;
        DWORD parts = (f & 0x00100000u) ? (f & 0x3Fu) : 0;
        WOW64_CONTEXT_ w32 = {};
        DWORD wf = 0x00010000u;
        if (parts & 0x01u) wf |= 0x01u;
        if (parts & 0x02u) wf |= 0x03u;
        if (parts & 0x04u) wf |= 0x04u;
        if (parts & 0x08u) wf |= 0x20u;
        if (parts & 0x10u) wf |= 0x10u;
        /* i386 CONTROL (0x01) holds both Eip/Esp/SegCs/EFlags/SegSs AND Ebp (AMD64 INTEGER): preserve the unrequested half. */
        if (((parts & 0x01u) != 0) != ((parts & 0x02u) != 0)) {
            w32.ContextFlags = 0x00010001u;
            if (!tt_rthread_context_machine(r.get(), &w32, sizeof w32, 0x14Cu, false)) return last_status();
        }
        w32.ContextFlags = wf;
        if (parts & 0x10u) {
            w32.Dr0 = (DWORD)local.Dr0; w32.Dr1 = (DWORD)local.Dr1; w32.Dr2 = (DWORD)local.Dr2;
            w32.Dr3 = (DWORD)local.Dr3; w32.Dr6 = (DWORD)local.Dr6; w32.Dr7 = (DWORD)local.Dr7;
        }
        if (parts & 0x01u) {
            w32.Eip = (DWORD)local.Rip; w32.Esp = (DWORD)local.Rsp;
            w32.SegCs = local.SegCs; w32.SegSs = local.SegSs; w32.EFlags = local.EFlags;
        }
        if (parts & 0x02u) {
            w32.Eax = (DWORD)local.Rax; w32.Ebx = (DWORD)local.Rbx; w32.Ecx = (DWORD)local.Rcx;
            w32.Edx = (DWORD)local.Rdx; w32.Ebp = (DWORD)local.Rbp; w32.Esi = (DWORD)local.Rsi; w32.Edi = (DWORD)local.Rdi;
        }
        if (parts & 0x04u) {
            w32.SegDs = local.SegDs; w32.SegEs = local.SegEs; w32.SegFs = local.SegFs; w32.SegGs = local.SegGs;
        }
        if (parts & 0x08u) {
            memcpy(w32.ExtendedRegisters, &local.FltSave, sizeof w32.ExtendedRegisters);
        }
        tt_ctx_ymm<WOW64_CONTEXT_> a;
        if (y.state) { a.c = w32; a.c.ContextFlags |= TT_CTX_XSTATE; a.y = y; }
        if (!tt_rthread_context_machine(r.get(), y.state ? &a.c : &w32, y.state ? sizeof a : sizeof w32, 0x14Cu, true)) return last_status();
        extern void tt_ntdll_sync_remote_wow64_cpu_area(tt_object *ro, void *teb32);
        tt_ntdll_sync_remote_wow64_cpu_area(r.get(), nullptr);
        return ST_SUCCESS;
    }
#endif
    return tt_thread_context(h, &local, true, self, y.state ? &y : nullptr) ? ST_SUCCESS : last_status();
}
#ifdef __x86_64__
/* x64: the exports are seh_asm.S's entries (SELF_CTX_ENTRY). They capture the caller's frame, which is the calling
 * thread's own context as the system call returns: what NtGetContextThread reports of it, and what
 * NtSetContextThread changes (the thread then goes on with it, rax = STATUS_SUCCESS). */
extern "C" {
WINAPI NTSTATUS tt_NtGetContextThread(HANDLE h, void *ctx);
WINAPI NTSTATUS tt_NtSetContextThread(HANDLE h, const void *ctx);
__attribute__((visibility("hidden"))) WINAPI NTSTATUS tt_nt_get_context_entry(HANDLE h, void *ctx, tt_self_context *self)
{
    tt_self_context_init(self);
    return nt_get_context_thread_impl(h, ctx, true, self);
}
__attribute__((visibility("hidden"))) WINAPI NTSTATUS tt_nt_set_context_entry(HANDLE h, const void *ctx, tt_self_context *self)
{
    tt_self_context_init(self);
    NTSTATUS st = nt_set_context_thread_impl(h, ctx, true, self);
    if (!st && self->apply) tt_self_context_leave(self, 0);
    return st;
}
}
#else
extern void tt_capture_fp_context32(CONTEXT *ctx);
extern "C" {
WINAPI NTSTATUS tt_NtGetContextThread(HANDLE h, void *ctx);
extern char tt_wow64_transition[], tt_wow64_transition_end[];
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_wow64_last_ebp __attribute__((tls_model("initial-exec")));
__attribute__((visibility("hidden"), used)) NTSTATUS tt_nt_get_context_entry32(HANDLE h, void *ctx, const uint32_t *regs)
{
    alignas(16) tt_self_context self = {};
    CONTEXT &sc = self.ctx;
    sc.ContextFlags = 0x0001003Fu /* CONTEXT_i386 | CONTEXT_ALL */;
    sc.Ebx = regs[0];
    sc.Esi = regs[1];
    sc.Edi = regs[2];
    sc.EFlags = regs[4];
    uintptr_t w_ebp = tt_wow64_last_ebp;
    uintptr_t ret_eip = regs[5];
    if (w_ebp && regs[3] == w_ebp && ret_eip >= (uintptr_t)tt_wow64_transition && ret_eip < (uintptr_t)tt_wow64_transition_end) {
        const uint32_t *wf = (const uint32_t *)w_ebp;
        sc.Ebp = wf[0];
        sc.Eip = wf[1];
        sc.Esp = (DWORD)(w_ebp + 8u);
    } else {
        sc.Ebp = regs[3];
        sc.Eip = (DWORD)ret_eip;
        sc.Esp = (DWORD)(uintptr_t)&regs[5];
    }
    uint16_t cs_v = 0, ds_v = 0, es_v = 0, ss_v = 0;
    __asm__ __volatile__("movw %%cs, %0; movw %%ds, %1; movw %%es, %2; movw %%ss, %3" : "=r"(cs_v), "=r"(ds_v), "=r"(es_v), "=r"(ss_v));
    sc.SegCs = cs_v; sc.SegDs = ds_v; sc.SegEs = es_v;
    sc.SegFs = 0x53; sc.SegGs = 0x2b; sc.SegSs = ss_v;   /* (Linux has others: RtlCaptureContext) */
    tt_capture_fp_context32(&sc);
    if (tt_xstate_flags() & TT_XS_AVX) tt_ymmh_save(self.ymmh);
    return nt_get_context_thread_impl(h, ctx, true, &self);
}
}
__asm__(".pushsection .text\n"
        ".globl tt_NtGetContextThread\n.hidden tt_NtGetContextThread\n.type tt_NtGetContextThread,@function\n"
        "tt_NtGetContextThread:\n"
        "    .cfi_startproc\n"
        "    pushfl\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    pushl %ebp\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_offset %ebp, -12\n"
        "    pushl %edi\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_offset %edi, -16\n"
        "    pushl %esi\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_offset %esi, -20\n"
        "    pushl %ebx\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_offset %ebx, -24\n"
        "    movl %esp, %eax\n"           /* regs: [ebx, esi, edi, ebp, eflags, ret_eip, h, ctx] */
        "    movl %esp, %ebp\n"
        "    .cfi_def_cfa_register %ebp\n"
        "    andl $-16, %esp\n"
        "    subl $4, %esp\n"
        "    pushl %eax\n"                /* arg3: regs */
        "    pushl 28(%eax)\n"            /* arg2: ctx */
        "    pushl 24(%eax)\n"            /* arg1: h */
        "    call tt_nt_get_context_entry32\n"
        "    movl %ebp, %esp\n"
        "    .cfi_def_cfa %esp, 24\n"
        "    popl %ebx\n"
        "    .cfi_adjust_cfa_offset -4\n"
        "    .cfi_restore %ebx\n"
        "    popl %esi\n"
        "    .cfi_adjust_cfa_offset -4\n"
        "    .cfi_restore %esi\n"
        "    popl %edi\n"
        "    .cfi_adjust_cfa_offset -4\n"
        "    .cfi_restore %edi\n"
        "    popl %ebp\n"
        "    .cfi_adjust_cfa_offset -4\n"
        "    .cfi_restore %ebp\n"
        "    addl $4, %esp\n"
        "    .cfi_adjust_cfa_offset -4\n"
        "    ret $8\n"
        "    .cfi_endproc\n"
        ".size tt_NtGetContextThread, .-tt_NtGetContextThread\n"
        ".popsection\n");
extern "C" WINAPI NTSTATUS tt_NtSetContextThread(HANDLE h, const void *ctx);   /* seh_asm.S */
extern bool tt_i386_set_self_context(HANDLE h, const CONTEXT *c, NTSTATUS *nt_st_out, const CONTEXT *caller);   /* misc.cpp */
extern "C" __attribute__((visibility("hidden"))) NTSTATUS tt_nt_set_context_c(HANDLE h, const void *ctx, const CONTEXT *caller)
{
    NTSTATUS st = 0;
    if (tt_i386_set_self_context(h, (const CONTEXT *)ctx, &st, caller)) return st;
    return nt_set_context_thread_impl(h, ctx, true);
}
#endif
NTSTATUS tt_nt_set_context_thread_internal(HANDLE ht, const CONTEXT *ctx)
{
    return nt_set_context_thread_impl(ht, ctx, false);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS queue_apc_spawn_slow(tt_object *t, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    extern DWORD tt_spawn_queue_start_apc(tt_object *t, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, bool user);
    DWORD e = tt_spawn_queue_start_apc(t, fn, a1, a2, a3, false);
    return !e ? ST_SUCCESS : e == 31 ? (NTSTATUS)0xC0000001u /* STATUS_UNSUCCESSFUL */ : e == ERROR_NOT_ENOUGH_MEMORY ? ST_NO_MEMORY : ST_NOT_SUPPORTED;
}
static WINAPI __attribute__((noinline)) bool queue_apc_bridge(tt_thread *t, bool special, apc3 *a)
{
    return special ? tt_queue_special_apc(t, apc3_thunk, (ULONG_PTR)a, apc3_drop)
                   : tt_queue_apc(t, apc3_thunk, (ULONG_PTR)a, apc3_drop);
}
static WINAPI TT_NOSP NTSTATUS queue_apc_with_reserve(HANDLE h, HANDLE reserve, ULONG flags, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    const bool special = (flags & 1u) != 0;
    if (special) {
#if !TT_64
        return ST_NOT_SUPPORTED;
#endif
    }
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = thread_ref(h, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x10 /* THREAD_SET_CONTEXT */)) return ST_ACCESS_DENIED;
    tt::Ref res;
    if (reserve) {
        if (tt_is_pseudo_handle(reserve)) return ST_OBJECT_TYPE_MISMATCH;
        res = tt::handle(reserve, 0);
        if (!res) return ST_INVALID_HANDLE;
        if (res->type != TT_OBJ_CUSTOM || res->u.custom.kind != 0x52455356 ||
            !res->u.custom.data || *(const ULONG *)res->u.custom.data != 0 /* MemoryReserveObjectTypeUserApc */)
            return ST_OBJECT_TYPE_MISMATCH;
    }
    if (r->u.thread.t && tt_apc_closed(r->u.thread.t))
        return (NTSTATUS)0xC0000001u /* STATUS_UNSUCCESSFUL */;
    if (!fn) {
        if (!r->u.thread.t) return ST_NOT_SUPPORTED;
        return ST_SUCCESS;
    }
    if (special) {
        if (!r->u.thread.t) return ST_NOT_SUPPORTED;
    }
    if (!special && !res && !(flags & 0x00010000u) && !r->u.thread.t)   /* another process's thread (spawn.cpp) */
        return queue_apc_spawn_slow(r.get(), fn, a1, a2, a3);
    /* a reserve object's apc3 lives in this process's heap and cannot travel to the child's early-bird slot */
    if (!r->u.thread.t) return ST_NOT_SUPPORTED;
    if (res && __atomic_exchange_n(&res->nt_busy, 1u, __ATOMIC_ACQ_REL) != 0)
        return (NTSTATUS)0xC00000F0u /* STATUS_INVALID_PARAMETER_2 */;
    apc3 *a = apc3_alloc();
    if (!a) {
        if (res) __atomic_store_n(&res->nt_busy, 0u, __ATOMIC_RELEASE);
        return ST_NO_MEMORY;
    }
    a->fn = (void (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR))fn;
    a->a1 = a1; a->a2 = a2; a->a3 = a3;
    a->reserve = res.release(); /* ownership transferred to apc3_thunk or apc3_drop */
    a->flags = flags;
    if (!queue_apc_bridge(r->u.thread.t, special, a))
        return tt_apc_closed(r->u.thread.t) ? (NTSTATUS)0xC0000001u /* STATUS_UNSUCCESSFUL */ : ST_NO_MEMORY;
    return ST_SUCCESS;
}
/* another process's APC for a thread of ours (hbroker.cpp, a native thread); user: QueueUserAPC's. 0 or a Win32 error */
DWORD tt_queue_apc_by_id(DWORD tid, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, bool user)
{
    tt::Ref o(tt_thread_object_by_id(tid));
    tt_thread *t = o ? o->u.thread.t : nullptr;
    if (!t || tt_apc_closed(t)) return 31 /* ERROR_GEN_FAILURE: STATUS_UNSUCCESSFUL, an ended thread */;
    bool ok;
    if (user) ok = tt_queue_apc(t, (void (WINAPI *)(ULONG_PTR))fn, a1);
    else {
        apc3 *a = apc3_alloc();
        if (!a) return ERROR_NOT_ENOUGH_MEMORY;
        a->fn = (void (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR))fn;
        a->a1 = a1; a->a2 = a2; a->a3 = a3;
        a->reserve = nullptr; a->flags = 0;
        ok = tt_queue_apc(t, apc3_thunk, (ULONG_PTR)a, apc3_drop);
    }
    return ok ? 0 : tt_apc_closed(t) ? 31 : ERROR_NOT_ENOUGH_MEMORY;
}
static WINAPI TT_NOSP NTSTATUS tt_NtQueueApcThread(HANDLE h, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    return queue_apc_with_reserve(h, nullptr, 0, fn, a1, a2, a3);
}
/* reserve: a UserApc reserve object or, in Ex on Windows 10 1809+, QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC (1) */
static WINAPI TT_NOSP NTSTATUS tt_NtQueueApcThreadEx(HANDLE h, HANDLE reserve, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    if ((ULONG_PTR)reserve == 1) {
#if !TT_64
        return ST_INVALID_HANDLE;
#else
        return queue_apc_with_reserve(h, nullptr, 1u, fn, a1, a2, a3);
#endif
    }
    return queue_apc_with_reserve(h, reserve, 0, fn, a1, a2, a3);
}
static WINAPI TT_NOSP NTSTATUS tt_NtQueueApcThreadEx2(HANDLE h, HANDLE reserve, ULONG flags, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    if (flags & ~0x00010001u) return !TT_64 && (flags & 1) ? (NTSTATUS)0xC00000BB : ST_INVALID_PARAMETER;   /* WoW64 refuses a special APC first */
    return queue_apc_with_reserve(h, reserve, flags, fn, a1, a2, a3);
}
bool tt_apc3_unwrap(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg,
                    void **real_fn, ULONG_PTR *a1, ULONG_PTR *a2, ULONG_PTR *a3, ULONG *flags_out)
{
    if (fn != apc3_thunk) return false;
    apc3 a = *(apc3 *)arg;
    apc3_free((apc3 *)arg);
    if (a.reserve) {
        __atomic_store_n(&a.reserve->nt_busy, 0u, __ATOMIC_RELEASE);
        tt_object_release(a.reserve);
    }
    *real_fn = (void *)a.fn;
    *a1 = a.a1;
    *a2 = a.a2;
    *a3 = a.a3;
    *flags_out = a.flags;
    return true;
}
/* delivers the calling thread's queued APCs and consumes its user-mode alert flag */
static WINAPI __attribute__((noinline, cold)) void nt_test_alert_run_apcs_slow(void)
{
    tt_run_apcs();
}
static WINAPI TT_NOSP NTSTATUS tt_NtTestAlert(void)
{
    tt_thread *me = tt_current();
    bool alerted = false;
    if (__builtin_expect(__atomic_load_n(&me->user_alerted, __ATOMIC_ACQUIRE) != 0, 0))
        alerted = __atomic_exchange_n(&me->user_alerted, 0, __ATOMIC_ACQ_REL) != 0;
    if (__builtin_expect(__atomic_load_n(&me->apcs, __ATOMIC_ACQUIRE) != nullptr ||
                         __atomic_load_n(&me->special_apcs, __ATOMIC_ACQUIRE) != nullptr, 0))
        nt_test_alert_run_apcs_slow();
    return alerted ? 0x00000101 /* STATUS_ALERTED */ : ST_SUCCESS;
}
#if TT_64
static WINAPI __attribute__((noinline)) BOOL queue_user_apc2_special(void *fn, HANDLE thread, ULONG_PTR data)
{
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(thread, TT_OBJ_THREAD, &rights);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x10 /* THREAD_SET_CONTEXT */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (!o->u.thread.t) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (tt_apc_closed(o->u.thread.t)) { tt_set_last_error(31 /* ERROR_GEN_FAILURE */); return FALSE; }
    if (!tt_queue_special_apc(o->u.thread.t, (void (WINAPI *)(ULONG_PTR))fn, data)) {
        tt_set_last_error(tt_apc_closed(o->u.thread.t) ? 31 /* ERROR_GEN_FAILURE */ : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}
#endif
static WINAPI TT_NOSP BOOL tt_QueueUserAPC2(void *fn, HANDLE thread, ULONG_PTR data, int flags)
{
    if (flags & ~1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & 1) {   /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC: x64 only (WoW64 returns ERROR_NOT_SUPPORTED) */
#if !TT_64
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
#else
        return queue_user_apc2_special(fn, thread, data);
#endif
    }
    API(qa, "kernel32", QueueUserAPC, DWORD (WINAPI *QueueUserAPC_t)(void *, HANDLE, ULONG_PTR));
    return qa(fn, thread, data) != 0;
}

/* ================================================================== process */

static WINAPI NTSTATUS tt_NtTerminateProcess(HANDLE h, LONG code)
{
    /* First NULL handle: terminate all other threads and remember exit code; second NULL handle: exit self with that code */
    if (!h) {
        static uint64_t null_term_state; /* bit 32 = seen, low 32 bits = exit code */
        uint64_t expected = 0;
        uint64_t desired = (1ULL << 32) | (uint32_t)code;
        if (!__atomic_compare_exchange_n(&null_term_state, &expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            UINT c = (UINT)(expected & 0xFFFFFFFFu);
            const void *caller = tt_sud_unwrap_caller(__builtin_return_address(0));
            extern void tt_trace_exit(const char *what, const void *caller, const void *h, unsigned code);
            extern void tt_log_self_terminate(const char *what, const void *caller, unsigned code);
            if (tt_debug) tt_trace_exit("NtTerminateProcess", caller, h, c);
            tt_log_self_terminate("NtTerminateProcess", caller, c);
            API(tp, "kernel32", TerminateProcess, BOOL (WINAPI *TerminateProcess_t)(HANDLE, UINT));
            tp((HANDLE)(LONG_PTR)-1, c);
            return ST_SUCCESS;
        }
        extern void tt_terminate_other_threads(UINT code);
        tt_terminate_other_threads((UINT)code);
        return ST_SUCCESS;
    }
    tt::Ref pr; bool self = false; DWORD prights = 0;
    if (NTSTATUS st = process_ref(h, pr, &self, &prights)) return st;
    if (!tt_rights_any(prights, 0x1 /* PROCESS_TERMINATE */)) return ST_ACCESS_DENIED;
    API(tp, "kernel32", TerminateProcess, BOOL (WINAPI *TerminateProcess_t)(HANDLE, UINT));
    extern bool tt_spawn_obj_ended(tt_object *o);
    if (self && (!pr || !tt_spawn_obj_ended(pr.get()))) {
        const void *caller = tt_sud_unwrap_caller(__builtin_return_address(0));   /* (a raw syscall: the program's code) */
        extern void tt_trace_exit(const char *what, const void *caller, const void *h, unsigned code);   /* loader.cpp */
        extern void tt_log_self_terminate(const char *what, const void *caller, unsigned code);          /* process_thread.cpp */
        if (tt_debug) tt_trace_exit("NtTerminateProcess", caller, h, (unsigned)code);
        tt_log_self_terminate("NtTerminateProcess", caller, (unsigned)code);
    }
    KeepLastError keep;
    if (tp(h, (UINT)code)) return ST_SUCCESS;
    NTSTATUS st = last_status();
    return st == ST_ACCESS_DENIED && pr && !pr->u.process.host && tt_spawn_obj_ended(pr.get()) ? (NTSTATUS)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */ : st;
}
static WINAPI __attribute__((noinline, cold)) void rtl_exit_trace_cold(const void *caller, DWORD code)
{
    extern void tt_trace_exit(const char *what, const void *caller, const void *h, unsigned code);   /* loader.cpp */
    tt_trace_exit("RtlExitUserProcess", tt_sud_unwrap_caller(caller), NULL, code);
}
static WINAPI TT_NOSP void tt_RtlExitUserProcess(DWORD code)
{
    API(ep, "kernel32", ExitProcess, void (WINAPI *ExitProcess_t)(UINT));
    if (__builtin_expect(tt_debug, 0)) rtl_exit_trace_cold(__builtin_return_address(0), code);
    ep(code);
}
static WINAPI __attribute__((noinline, cold)) BOOLEAN is_current_process_slow(HANDLE h)
{
    return is_self_process(h);
}
static WINAPI TT_NOSP BOOLEAN tt_RtlIsCurrentProcess(HANDLE h)
{
    if (__builtin_expect(h == (HANDLE)(LONG_PTR)-1, 1)) return TRUE;
    return is_current_process_slow(h);
}
static WINAPI __attribute__((noinline, cold)) BOOLEAN is_current_thread_slow(HANDLE h)
{
    tt::Ref r = tt::handle(h, TT_OBJ_THREAD);
    return r && r->u.thread.t == tt_current();
}
static WINAPI TT_NOSP BOOLEAN tt_RtlIsCurrentThread(HANDLE h)
{
    if (__builtin_expect(h == (HANDLE)(LONG_PTR)-2, 1)) return TRUE;
    return is_current_thread_slow(h);
}
static WINAPI TT_NOSP void *tt_RtlGetCurrentPeb(void)
{
    return __builtin_expect(tt_thread_has_teb_ms(), 1) ? *(void *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
}
static WINAPI TT_NOSP ULONG tt_NtGetCurrentProcessorNumber(void) { API(g, "kernel32", GetCurrentProcessorNumber, DWORD (WINAPI *GetCurrentProcessorNumber_t)(void)); return g(); }
extern "C" WINAPI DWORD tt_current_cpu_rdtscp_ms(void);   /* process_thread.cpp */
struct PROCESSOR_NUMBER_ { WORD Group; BYTE Number; BYTE Reserved; };
static_assert(sizeof(PROCESSOR_NUMBER_) == 4, "PROCESSOR_NUMBER size");
static WINAPI TT_NOSP NTSTATUS tt_NtGetCurrentProcessorNumberEx(PROCESSOR_NUMBER_ *proc)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(proc, sizeof *proc, &pst)) return pst;
    PROCESSOR_NUMBER_ pn = { 0, (BYTE)tt_current_cpu_rdtscp_ms(), 0 };
    if (!tt_poke_copy(proc, &pn, sizeof pn)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP ULONG tt_NtGetTickCount(void) { API(g, "kernel32", GetTickCount, DWORD (WINAPI *GetTickCount_t)(void)); return g(); }
static WINAPI TT_NOSP NTSTATUS tt_NtFlushProcessWriteBuffers(void) { API(f, "kernel32", FlushProcessWriteBuffers, void (WINAPI *FlushProcessWriteBuffers_t)(void)); f(); return ST_SUCCESS; }
static WINAPI TT_NOSP NTSTATUS tt_NtFlushWriteBuffer(void) { __sync_synchronize(); return ST_SUCCESS; }

/* ================================================================== tokens */

static WINAPI __attribute__((noinline)) NTSTATUS nt_open_process_token_inner(HANDLE process, DWORD access, ULONG attrs, HANDLE *token)
{
    if (process != (HANDLE)(LONG_PTR)-1) {
        tt::Ref any = tt::handle(process, 0);
        if (!any) return ST_INVALID_HANDLE;
        if (any->type != TT_OBJ_PROCESS) return ST_OBJECT_TYPE_MISMATCH;
    }
    extern BOOL tt_open_process_token_ex(HANDLE p, DWORD access, bool inherit, HANDLE *t);
    KeepLastError keep;
    HANDLE out = NULL;
    if (!tt_open_process_token_ex(process, access, (attrs & 2 /* OBJ_INHERIT */) != 0, &out)) return last_status();
    tt::Ref tr = tt::handle(out, TT_OBJ_CUSTOM);
    if (!tt_poke_copy(token, &out, sizeof out)) {
        if (tr) tt_handle_close_if(out, tr.get());
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS tt_NtOpenProcessTokenEx(HANDLE process, DWORD access, ULONG attrs, HANDLE *token)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(token, sizeof *token, &pst)) return pst;
#if !TT_64
    { HANDLE zero = NULL; if (!tt_poke_copy(token, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }
#endif
    if (attrs & ~0x7F2u) return ST_INVALID_PARAMETER;
    if (process != (HANDLE)(LONG_PTR)-1) {
        LONG_PTR v = (LONG_PTR)process;
        if (v == -2 || v == -4 || v == -5 || v == -6) return ST_OBJECT_TYPE_MISMATCH;
    }
    return nt_open_process_token_inner(process, access, attrs, token);
}
static WINAPI TT_NOSP NTSTATUS tt_NtOpenProcessToken(HANDLE process, DWORD access, HANDLE *token) { return tt_NtOpenProcessTokenEx(process, access, 0, token); }
static WINAPI __attribute__((noinline)) NTSTATUS nt_open_thread_token_inner(HANDLE thread, DWORD access, BOOLEAN as_self, ULONG attrs, HANDLE *token)
{
    if (thread != (HANDLE)(LONG_PTR)-2) {
        tt::Ref any = tt::handle(thread, 0);
        if (!any) return ST_INVALID_HANDLE;
        if (any->type != TT_OBJ_THREAD) return ST_OBJECT_TYPE_MISMATCH;
    }
    extern BOOL tt_open_thread_token_ex(HANDLE th, DWORD access, BOOL self, bool inherit, HANDLE *t);
    KeepLastError keep;
    HANDLE out = NULL;
    if (!tt_open_thread_token_ex(thread, access, as_self, (attrs & 2 /* OBJ_INHERIT */) != 0, &out)) return last_status();
    tt::Ref tr = tt::handle(out, TT_OBJ_CUSTOM);
    if (!tt_poke_copy(token, &out, sizeof out)) {
        if (tr) tt_handle_close_if(out, tr.get());
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS tt_NtOpenThreadTokenEx(HANDLE thread, DWORD access, BOOLEAN as_self, ULONG attrs, HANDLE *token)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(token, sizeof *token, &pst)) return pst;
#if !TT_64
    { HANDLE zero = NULL; if (!tt_poke_copy(token, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }
#endif
    if (attrs & ~0x7F2u) return ST_INVALID_PARAMETER;
    if (thread != (HANDLE)(LONG_PTR)-2) {
        LONG_PTR v = (LONG_PTR)thread;
        if (v == -1 || v == -4 || v == -5 || v == -6) return ST_OBJECT_TYPE_MISMATCH;
    }
    return nt_open_thread_token_inner(thread, access, as_self, attrs, token);
}
static WINAPI TT_NOSP NTSTATUS tt_NtOpenThreadToken(HANDLE thread, DWORD access, BOOLEAN as_self, HANDLE *token) { return tt_NtOpenThreadTokenEx(thread, access, as_self, 0, token); }

#if !TT_64
TT_EXPORTS("ntdll", ntdll_wow64_cpu, { "NtWow64GetCurrentProcessorNumber", (void *)tt_NtGetCurrentProcessorNumber },
    { "NtWow64GetCurrentProcessorNumberEx", (void *)tt_NtGetCurrentProcessorNumberEx })
#endif
TT_EXPORTS("ntdll", ntdll_thread,
    TT_X(NtCreateThreadEx), TT_X(RtlCreateUserThread), TT_X(NtOpenThread), TT_X(NtSuspendThread), TT_X(NtResumeThread), TT_X(NtAlertResumeThread),
    TT_X(NtGetNextThread), TT_X(NtGetNextProcess), TT_X(NtTerminateThread),
    TT_X(NtGetContextThread), TT_X(NtSetContextThread), TT_X(NtQueueApcThread), TT_X(NtQueueApcThreadEx), TT_X(NtQueueApcThreadEx2), TT_X(NtTestAlert),
    TT_X(NtTerminateProcess), TT_X(RtlExitUserProcess), TT_X(RtlIsCurrentProcess), TT_X(RtlIsCurrentThread), TT_X(RtlGetCurrentPeb),
    TT_X(NtGetCurrentProcessorNumber), TT_X(NtGetCurrentProcessorNumberEx), TT_X(NtGetTickCount),
    TT_X(NtFlushProcessWriteBuffers), TT_X(NtFlushWriteBuffer),
    TT_X(NtOpenProcessToken), TT_X(NtOpenProcessTokenEx), TT_X(NtOpenThreadToken), TT_X(NtOpenThreadTokenEx),
    { "ZwCreateThreadEx", (void *)tt_NtCreateThreadEx }, { "ZwOpenThread", (void *)tt_NtOpenThread }, { "ZwSuspendThread", (void *)tt_NtSuspendThread },
    { "ZwResumeThread", (void *)tt_NtResumeThread }, { "ZwAlertResumeThread", (void *)tt_NtAlertResumeThread },
    { "ZwGetNextThread", (void *)tt_NtGetNextThread }, { "ZwGetNextProcess", (void *)tt_NtGetNextProcess },
    { "ZwTerminateThread", (void *)tt_NtTerminateThread },
    { "ZwGetContextThread", (void *)tt_NtGetContextThread }, { "ZwSetContextThread", (void *)tt_NtSetContextThread },
    { "ZwQueueApcThread", (void *)tt_NtQueueApcThread }, { "ZwTerminateProcess", (void *)tt_NtTerminateProcess },
    { "ZwOpenProcessToken", (void *)tt_NtOpenProcessToken }, { "ZwOpenProcessTokenEx", (void *)tt_NtOpenProcessTokenEx },
    { "ZwOpenThreadToken", (void *)tt_NtOpenThreadToken }, { "ZwOpenThreadTokenEx", (void *)tt_NtOpenThreadTokenEx },
    { "ZwGetCurrentProcessorNumberEx", (void *)tt_NtGetCurrentProcessorNumberEx },
    { "ZwFlushWriteBuffer", (void *)tt_NtFlushWriteBuffer })
TT_EXPORTS("kernel32", ntdll_thread_k32, TT_X(QueueUserAPC2))
