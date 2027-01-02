/*
 * ntdll process, thread, heap, lock, timer-queue, and secure-memory RTL exports
 * (tests/ntdll_wave2_529.c):
 *
 *   proc/thr   RtlSetProcessIsCritical, RtlSetThreadIsCritical, RtlSetThreadPoolStartFunc,
 *              RtlCheckProcessParameters, RtlInitializeContext, RtlRemoteCall,
 *              RtlQueueApcWow64Thread
 *   heap       RtlEnumProcessHeaps, RtlValidateProcessHeaps, RtlExtendHeap, RtlProtectHeap,
 *              RtlZeroHeap, RtlUsageHeap, RtlCreateTagHeap, RtlQueryTagHeap
 *   locks/cs   RtlQueryProcessLockInformation, RtlCheckForOrphanedCriticalSections,
 *              RtlEnableEarlyCriticalSectionEventCreation, RtlpNotOwnerCriticalSection
 *   timers     RtlCancelTimer, RtlSetTimer, RtlDeleteTimerQueue
 *   securemem  RtlRegisterSecureMemoryCacheCallback, RtlFlushSecureMemoryCache
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "frame_trace.h"
#include "util/code_ptr.h"
#include "util/wow64_mirror.h"
#include "util/win_id.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/handle_rights.h"
#include "util/peek_len.h"
#include "util/popcount.h"
#include "util/retire_drain.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "nt_internal.h"
#include "nt_hook_call.h"
#include <algorithm>
#include <deque>
#include <errno.h>
#include <linux/futex.h>
#include <memory>
#include <new>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern __thread bool tt_unwind_ending;
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

struct tt_heap_debug_info_ {
    void *base;
    DWORD flags;
    USHORT overhead;
    SIZE_T allocated;
    SIZE_T committed;
    ULONG entries;
};
extern "C" ULONG tt_collect_process_heaps_info(tt_heap_debug_info_ *out, ULONG max_out);
extern "C" void *tt_encode_pointer_with(void *, uint32_t);
extern "C" void *tt_decode_pointer_with(void *, uint32_t);
extern NTSTATUS tt_nt_query_info_process_internal(HANDLE hp, int cls, void *buf, ULONG len, ULONG *ret);

namespace {

using tt::KeepLastError;

constexpr NTSTATUS ST_SUCCESS = 0, ST_UNSUCCESSFUL = (NTSTATUS)0xC0000001,
    ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_HANDLE = (NTSTATUS)0xC0000008,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017,
    ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024,
    ST_PRIVILEGE_NOT_HELD = (NTSTATUS)0xC0000061, ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB;

#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

using RTL_DEBUG_INFO_ = tt_rtl_debug_info;

NTSTATUS validate_process_handle(HANDLE h, bool *is_self, DWORD want_access = 0)
{
    *is_self = false;
    if (h == (HANDLE)(LONG_PTR)-1) {
        *is_self = true;
        return ST_SUCCESS;
    }
    tt::Ref r;
    DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &rights)) return st;
    if (want_access && !tt_rights_all(rights, want_access)) return ST_ACCESS_DENIED;
    *is_self = tt_process_is_self(r.get());
    return ST_SUCCESS;
}

NTSTATUS validate_thread_handle(HANDLE h, tt::Ref *out_ref, bool *is_self_thread)
{
    *is_self_thread = false;
    if (h == (HANDLE)(LONG_PTR)-2) {
        *is_self_thread = true;
        return ST_SUCCESS;
    }
    LONG_PTR v = (LONG_PTR)h;
    if (v == -1 || v == -4 || v == -5 || v == -6) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref r = tt::handle(h, 0);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_THREAD) return ST_OBJECT_TYPE_MISMATCH;
    if (r->u.thread.t && tt_thread_has_teb() && r->u.thread.t->tid == tt_current()->tid) *is_self_thread = true;
    if (out_ref) *out_ref = std::move(r);
    return ST_SUCCESS;
}

} // namespace

/* ================================================================== Process & Thread */

static pthread_mutex_t g_tp_start_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_tp_start_func = nullptr;
static void *g_tp_exit_func = nullptr;

static WINAPI NTSTATUS tt_RtlSetProcessIsCritical(BOOLEAN new_val, BOOLEAN *old_val, BOOLEAN check_flag)
{
    NTSTATUS pst = 0;
    if (old_val && !tt_probe_write_range(old_val, sizeof(BOOLEAN), &pst)) return pst;
    if (check_flag) {
        uint8_t *peb = tt_current_peb();
        uint32_t gflags = 0;
        if (!peb || !tt_peek_u32(peb + PEB_NtGlobalFlag, &gflags) || !(gflags & 0x00100000u /* FLG_ENABLE_SYSTEM_CRIT_BREAKS */)) {
            if (old_val) *old_val = FALSE;
            return ST_UNSUCCESSFUL;
        }
    }
    if (old_val) {
        ULONG cur = 0;
        NTSTATUS qst = 0;
        if (!::tt_ntdll_hooked_qip((HANDLE)(LONG_PTR)-1, 29 /* ProcessBreakOnTermination */, &cur, sizeof(cur), nullptr, &qst))
            qst = tt_nt_query_info_process_internal((HANDLE)(LONG_PTR)-1, 29 /* ProcessBreakOnTermination */, &cur, sizeof(cur), nullptr);
        if (qst == ST_SUCCESS)
            *old_val = cur ? TRUE : FALSE;
        else
            *old_val = FALSE;
    }
    ULONG v = new_val ? 1u : 0u;
    return tt_nt_set_info_process_internal((HANDLE)(LONG_PTR)-1, 29 /* ProcessBreakOnTermination */, &v, sizeof(v));
}

static WINAPI NTSTATUS tt_RtlSetThreadIsCritical(BOOLEAN new_val, BOOLEAN *old_val, BOOLEAN need_breaks)
{
    NTSTATUS pst = 0;
    if (old_val && !tt_probe_write_range(old_val, sizeof(BOOLEAN), &pst)) return pst;
    if (need_breaks) {
        uint8_t *peb = tt_current_peb();
        uint32_t gflags = 0;
        if (!peb || !tt_peek_u32(peb + PEB_NtGlobalFlag, &gflags) || !(gflags & 0x00100000u /* FLG_ENABLE_SYSTEM_CRIT_BREAKS */)) {
            if (old_val) *old_val = FALSE;
            return ST_UNSUCCESSFUL;
        }
    }
    if (old_val) {
        ULONG cur = 0;
        NTSTATUS qst = tt_nt_query_info_thread_internal((HANDLE)(LONG_PTR)-2, 18 /* ThreadBreakOnTermination */, &cur, sizeof(cur), nullptr);
        *old_val = (qst == ST_SUCCESS && cur) ? TRUE : FALSE;
    }
    ULONG v = new_val ? 1u : 0u;
    return tt_nt_set_info_thread_internal((HANDLE)(LONG_PTR)-2, 18 /* ThreadBreakOnTermination */, &v, sizeof(v));
}

static WINAPI NTSTATUS tt_RtlSetThreadPoolStartFunc(void *start_func, void *exit_func)
{
    tt::ScopedLock l(g_tp_start_lock);
    g_tp_start_func = start_func;
    g_tp_exit_func = exit_func;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlCheckProcessParameters(void *params, const WCHAR *str, ULONG *out_val, ULONG flags)
{
    (void)str;
    (void)flags;
    NTSTATUS pst = 0;
    if (!params) return ST_INVALID_PARAMETER;
    if (out_val && !tt_probe_write_range(out_val, sizeof(ULONG), &pst)) return pst;
    ULONG hdr[4] = {};
    if (!tt_probe_read_range(params, sizeof(hdr), &pst)) return pst;
    if (!tt_peek_copy(hdr, params, sizeof(hdr))) return ST_ACCESS_VIOLATION;
    ULONG max_len = hdr[0], cur_len = hdr[1];
    if (max_len < sizeof(hdr) || cur_len > max_len) return ST_INVALID_PARAMETER;
    if (out_val && !tt_poke_copy(out_val, &hdr[2], sizeof(ULONG))) return ST_ACCESS_VIOLATION; /* RTL_USER_PROCESS_PARAMETERS.Flags */
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlInitializeContext(HANDLE process, CONTEXT *ctx, void *param, void *initial_pc, void *initial_sp)
{
    NTSTATUS pst = 0;
    if (!ctx) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ctx, sizeof(CONTEXT), &pst)) return pst;
    bool self = false;
    if (NTSTATUS st = validate_process_handle(process, &self)) return st;

    CONTEXT local_ctx = {};
#if TT_64
    local_ctx.ContextFlags = CONTEXT_FULL;
    local_ctx.SegCs = 0x33;
    local_ctx.SegDs = 0x2B;
    local_ctx.SegEs = 0x2B;
    local_ctx.SegFs = 0x53;
    local_ctx.SegGs = 0x2B;
    local_ctx.SegSs = 0x2B;
    local_ctx.EFlags = 0x200; /* IF */
    local_ctx.MxCsr = 0x1F80;
    local_ctx.FltSave.ControlWord = 0x027F;
    local_ctx.FltSave.MxCsr = 0x1F80;
    local_ctx.Rip = (DWORD64)(uintptr_t)initial_pc;
    local_ctx.Rcx = (DWORD64)(uintptr_t)param;
    if (initial_sp) {
        uintptr_t sp = ((uintptr_t)initial_sp & ~(uintptr_t)0xFu) - 8u;
        local_ctx.Rsp = (DWORD64)sp;
    }
#else
    local_ctx.ContextFlags = CONTEXT_FULL;
    local_ctx.SegCs = 0x23;
    local_ctx.SegDs = 0x2B;
    local_ctx.SegEs = 0x2B;
    local_ctx.SegFs = 0x53;
    local_ctx.SegGs = 0x2B;
    local_ctx.SegSs = 0x2B;
    local_ctx.EFlags = 0x200; /* IF */
    local_ctx.FloatSave.ControlWord = 0x027F;
    local_ctx.Eip = (DWORD)(uintptr_t)initial_pc;
    local_ctx.Eax = (DWORD)(uintptr_t)initial_pc;
    local_ctx.Ebx = (DWORD)(uintptr_t)param;
    if (initial_sp) {
        uintptr_t sp = (uintptr_t)initial_sp & ~(uintptr_t)3u;
        if (self && sp >= 8u && tt_probe_write_range((void *)(sp - 8u), 8u, &pst)) {
            DWORD frame[2] = { 0u, (DWORD)(uintptr_t)param };
            if (tt_poke_copy((void *)(sp - 8u), frame, sizeof(frame)))
                sp -= 8u;
        }
        local_ctx.Esp = (DWORD)sp;
    }
#endif
    if (!tt_poke_copy(ctx, &local_ctx, sizeof(local_ctx))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlRemoteCall(HANDLE process, HANDLE thread, void *call_site,
                                        ULONG arg_count, ULONG_PTR *args, BOOLEAN pass_context, BOOLEAN already_suspended)
{
    NTSTATUS pst = 0;
    bool self_proc = false;
    if (NTSTATUS st = validate_process_handle(process, &self_proc, 0x20u /* PROCESS_VM_WRITE */)) return st;
    tt::Ref tref;
    bool self_thr = false;
    if (NTSTATUS st = validate_thread_handle(thread, &tref, &self_thr)) return st;
    if (!self_proc) return ST_ACCESS_DENIED;
    if (self_thr || !tref || !tref->u.thread.t || !call_site || arg_count > 16) return ST_INVALID_PARAMETER;
    ULONG_PTR local_args[16] = {};
    if (arg_count > 0) {
        if (!args || !tt_probe_read_range(args, (size_t)arg_count * sizeof(ULONG_PTR), &pst))
            return args ? pst : ST_INVALID_PARAMETER;
        if (!tt_peek_copy(local_args, args, (size_t)arg_count * sizeof(ULONG_PTR)))
            return ST_ACCESS_VIOLATION;
    }

    API(susp, "ntdll", NtSuspendThread, NTSTATUS (WINAPI *NtSuspendThread_t)(HANDLE, ULONG *));
    API(res,  "ntdll", NtResumeThread,  NTSTATUS (WINAPI *NtResumeThread_t)(HANDLE, ULONG *));
    if (!susp || !res) return ST_NOT_SUPPORTED;

    bool did_suspend = false;
    if (!already_suspended) {
        NTSTATUS st = susp(thread, nullptr);
        if (st) return st;
        did_suspend = true;
    }

    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_FULL;
    NTSTATUS st = tt_nt_get_context_thread_internal(thread, &ctx);
    if (!st) {
#if TT_64
        uintptr_t orig_sp = (uintptr_t)ctx.Rsp;
        uintptr_t orig_rip = (uintptr_t)ctx.Rip;
        size_t total_args = (size_t)arg_count + (pass_context ? 1u : 0u);
        size_t frame_args = total_args > 4 ? total_args : 4;
        size_t slots_bytes = (frame_args + 1u) * sizeof(ULONG_PTR);
        uintptr_t sp = orig_sp;
        uintptr_t saved_ctx_addr = 0;
        bool sp_ok = true;
        if (pass_context) {
            if (sp < sizeof(CONTEXT) + 0x100u) sp_ok = false;
            else {
                sp = (sp - sizeof(CONTEXT)) & ~(uintptr_t)15u;
                saved_ctx_addr = sp;
            }
        }
        if (sp_ok) {
            if (sp < slots_bytes + sizeof(ULONG_PTR) + 0x100u) sp_ok = false;
            else {
                sp = (sp - slots_bytes) & ~(uintptr_t)15u;
                sp -= sizeof(ULONG_PTR); /* return address slot -> 16n+8 alignment on entry */
            }
        }
        if (!sp_ok || sp >= orig_sp || !tt_probe_write_range((void *)sp, orig_sp - sp, &pst)) {
            st = pst ? pst : ST_ACCESS_VIOLATION;
        } else {
            bool poke_ok = !pass_context || tt_poke_copy((void *)saved_ctx_addr, &ctx, sizeof(CONTEXT));
            if (poke_ok) poke_ok = tt_poke_copy((void *)sp, &orig_rip, sizeof orig_rip);
            ULONG_PTR eff_args[17] = {};
            size_t idx = 0;
            if (pass_context) eff_args[idx++] = saved_ctx_addr;
            for (ULONG i = 0; i < arg_count; i++) eff_args[idx++] = local_args[i];
            if (idx > 0) ctx.Rcx = eff_args[0];
            if (idx > 1) ctx.Rdx = eff_args[1];
            if (idx > 2) ctx.R8  = eff_args[2];
            if (idx > 3) ctx.R9  = eff_args[3];
            for (size_t i = 4; poke_ok && i < idx; i++)
                poke_ok = tt_poke_copy((ULONG_PTR *)sp + 1 + i, &eff_args[i], sizeof(ULONG_PTR));
            if (!poke_ok) st = ST_ACCESS_VIOLATION;
            else {
                ctx.Rsp = (DWORD64)sp;
                ctx.Rip = (DWORD64)(uintptr_t)call_site;
                st = tt_nt_set_context_thread_internal(thread, &ctx);
            }
        }
#else
        uintptr_t orig_sp = (uintptr_t)ctx.Esp;
        uintptr_t orig_eip = (uintptr_t)ctx.Eip;
        size_t total_args = (size_t)arg_count + (pass_context ? 1u : 0u);
        size_t slots_bytes = (total_args + 1u) * sizeof(DWORD);
        uintptr_t sp = orig_sp;
        uintptr_t saved_ctx_addr = 0;
        bool sp_ok = true;
        if (pass_context) {
            if (sp < sizeof(CONTEXT) + 0x100u) sp_ok = false;
            else {
                sp = (sp - sizeof(CONTEXT)) & ~(uintptr_t)15u;
                saved_ctx_addr = sp;
            }
        }
        if (sp_ok) {
            if (sp < slots_bytes + 0x100u) sp_ok = false;
            else sp -= slots_bytes;
        }
        if (!sp_ok || sp >= orig_sp || !tt_probe_write_range((void *)sp, orig_sp - sp, &pst)) {
            st = pst ? pst : ST_ACCESS_VIOLATION;
        } else {
            bool poke_ok = !pass_context || tt_poke_copy((void *)saved_ctx_addr, &ctx, sizeof(CONTEXT));
            DWORD slots_buf[18] = {};
            size_t pos = 0;
            slots_buf[pos++] = (DWORD)orig_eip;
            if (pass_context) slots_buf[pos++] = (DWORD)saved_ctx_addr;
            for (ULONG i = 0; i < arg_count; i++) slots_buf[pos++] = (DWORD)local_args[i];
            if (poke_ok) poke_ok = tt_poke_copy((void *)sp, slots_buf, pos * sizeof(DWORD));
            if (!poke_ok) st = ST_ACCESS_VIOLATION;
            else {
                ctx.Esp = (DWORD)sp;
                ctx.Eip = (DWORD)(uintptr_t)call_site;
                st = tt_nt_set_context_thread_internal(thread, &ctx);
            }
        }
#endif
    }

    if (did_suspend) res(thread, nullptr);
    return st;
}

static WINAPI NTSTATUS tt_RtlQueueApcWow64Thread(HANDLE thread, void *apc_routine, void *arg1, void *arg2, void *arg3)
{
    API(qapc, "ntdll", NtQueueApcThread,
        NTSTATUS (WINAPI *NtQueueApcThread_t)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR));
    if (!qapc) return ST_NOT_SUPPORTED;
    return qapc(thread, apc_routine, (ULONG_PTR)arg1, (ULONG_PTR)arg2, (ULONG_PTR)arg3);
}

/* ================================================================== Heap APIs */

namespace {

struct RTL_HEAP_USAGE_ENTRY_ {
    RTL_HEAP_USAGE_ENTRY_ *Next;
    void *Address;
    SIZE_T Size;
    USHORT AllocatorBackTraceIndex;
    USHORT TagIndex;
};
static_assert(sizeof(RTL_HEAP_USAGE_ENTRY_) == (TT_64 ? 0x20 : 0x10), "RTL_HEAP_USAGE_ENTRY size");

struct RTL_HEAP_USAGE_ {
    ULONG Length;
    SIZE_T BytesAllocated;
    SIZE_T BytesCommitted;
    SIZE_T BytesReserved;
    SIZE_T BytesReservedMaximum;
    RTL_HEAP_USAGE_ENTRY_ *Entries;
    RTL_HEAP_USAGE_ENTRY_ *AddedEntries;
    RTL_HEAP_USAGE_ENTRY_ *RemovedEntries;
    ULONG_PTR Reserved[8];
};
static_assert(sizeof(RTL_HEAP_USAGE_) == (TT_64 ? 0x80 : 0x40), "RTL_HEAP_USAGE size");

struct RTL_HEAP_TAG_INFO_ {
    ULONG NumberOfAllocations;
    ULONG NumberOfFrees;
    SIZE_T BytesAllocated;
};
static_assert(offsetof(RTL_HEAP_TAG_INFO_, BytesAllocated) == 8, "RTL_HEAP_TAG_INFO.BytesAllocated");
static_assert(sizeof(RTL_HEAP_TAG_INFO_) == (TT_64 ? 16 : 12), "RTL_HEAP_TAG_INFO size");

/* Genuine Win32 14-bit heap tag index limit: RtlCreateTagHeap returns first_index << 18 in ULONG */
constexpr size_t MAX_WIN32_HEAP_TAG_INDEX = 0x3FFFu;

struct HeapTagRecord {
    WCHAR *guest_name; /* guest heap buffer (25 WCHARs: 24 chars + NUL) */
    ULONG allocs;
    ULONG frees;
    SIZE_T bytes;
};

struct HeapTagTable {
    std::vector<HeapTagRecord> tags; /* guest_name is separately heap-allocated; 0-indexed => tag_index = idx + 1 */
};

pthread_mutex_t g_heap_extra_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HANDLE, bool> g_heap_protected;
std::unordered_map<HANDLE, HeapTagTable> g_heap_tags;

std::vector<HANDLE> snapshot_process_heaps()
{
    API(gph, "ntdll", RtlGetProcessHeaps, ULONG (WINAPI *RtlGetProcessHeaps_t)(ULONG, HANDLE *));
    if (!gph) return {};
    ULONG n = gph(0, nullptr);
    if (!n) return {};
    std::vector<HANDLE> hs(n + 8);
    ULONG got = gph((ULONG)hs.size(), hs.data());
    if (got > hs.size()) {
        hs.resize(got + 8);
        got = gph((ULONG)hs.size(), hs.data());
    }
    if (got < hs.size()) hs.resize(got);
    return hs;
}

bool is_valid_heap_handle(HANDLE heap)
{
    if (!heap) return false;
    API(val, "ntdll", RtlValidateHeap, BOOLEAN (WINAPI *RtlValidateHeap_t)(HANDLE, ULONG, const void *));
    return val && val(heap, 0, nullptr) != 0;
}

} // namespace

static WINAPI NTSTATUS tt_RtlEnumProcessHeaps(NTSTATUS (WINAPI *enum_routine)(HANDLE, void *), void *param)
{
    if (!enum_routine) return ST_INVALID_PARAMETER;
    if (!tt_code_callable((const void *)enum_routine)) return ST_ACCESS_VIOLATION;
    auto *hs = new (std::nothrow) std::vector<HANDLE>(snapshot_process_heaps());
    if (!hs) return ST_NO_MEMORY;
    auto drop = [](void *p) { delete static_cast<std::vector<HANDLE> *>(p); };
    NTSTATUS ret = ST_SUCCESS;
    {
        tt::UnwindUndo undo(hs, drop);
        for (HANDLE h : *hs) {
            if (!tt_code_callable((const void *)enum_routine)) { ret = ST_ACCESS_VIOLATION; break; }
            NTSTATUS st;
            {
                tt::AppCall app;
                st = enum_routine(h, param);
            }
            if (st != ST_SUCCESS) { ret = st; break; }
        }
    }
    drop(hs);
    return ret;
}

static WINAPI BOOLEAN tt_RtlValidateProcessHeaps(void)
{
    API(val, "ntdll", RtlValidateHeap, BOOLEAN (WINAPI *RtlValidateHeap_t)(HANDLE, ULONG, const void *));
    if (!val) return FALSE;
    std::vector<HANDLE> hs = snapshot_process_heaps();
    for (HANDLE h : hs) {
        if (!val(h, 0, nullptr)) return FALSE;
    }
    return TRUE;
}

static WINAPI NTSTATUS tt_RtlExtendHeap(HANDLE heap, ULONG flags, void *base, SIZE_T size)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (!is_valid_heap_handle(heap)) return ST_INVALID_HANDLE;
    if (!base || !size) return ST_INVALID_PARAMETER;
    size_t probe_len = size > 4096 ? 4096 : (size_t)size;
    if (!tt_probe_write_range(base, probe_len, &pst)) return pst;
    /* Discontinued in Vista+: external heap segment extension is not supported */
    return ST_NOT_SUPPORTED;
}

static WINAPI void tt_RtlProtectHeap(HANDLE heap, BOOLEAN make_readonly)
{
    if (!is_valid_heap_handle(heap)) return;
    tt::SysvScopedLock l(g_heap_extra_lock);
    auto it = g_heap_protected.find(heap);
    if (it != g_heap_protected.end()) it->second = (make_readonly != 0);
    else if (tt::try_hash_insert_probe(g_heap_protected)) g_heap_protected[heap] = (make_readonly != 0);
}

static WINAPI BOOLEAN tt_RtlZeroHeap(HANDLE heap, ULONG flags)
{
    if (!is_valid_heap_handle(heap)) return FALSE;
    API(lock,    "ntdll", RtlLockHeap,    BOOLEAN (WINAPI *RtlLockHeap_t)(HANDLE));
    API(unlock,  "ntdll", RtlUnlockHeap,  BOOLEAN (WINAPI *RtlUnlockHeap_t)(HANDLE));
    API(compact, "ntdll", RtlCompactHeap, ULONG (WINAPI *RtlCompactHeap_t)(HANDLE, ULONG));
    bool locked = lock && lock(heap) != 0;
    if (compact) compact(heap, flags);
    if (locked && unlock) unlock(heap);
    return TRUE;
}

static WINAPI NTSTATUS tt_RtlUsageHeap(HANDLE heap, ULONG flags, RTL_HEAP_USAGE_ *usage)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (!usage) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(usage, sizeof(RTL_HEAP_USAGE_), &pst)) return pst;
    if (usage->Length != sizeof(RTL_HEAP_USAGE_)) return ST_INVALID_PARAMETER;
    if (!is_valid_heap_handle(heap)) return ST_INVALID_HANDLE;

    ULONG n = tt_collect_process_heaps_info(nullptr, 0);
    std::vector<tt_heap_debug_info_> snap(n + 4);
    ULONG got = tt_collect_process_heaps_info(snap.data(), (ULONG)snap.size());
    if (got < snap.size()) snap.resize(got);

    for (const auto &info : snap) {
        if (info.base == heap) {
            usage->BytesAllocated = info.allocated;
            usage->BytesCommitted = info.committed;
            usage->BytesReserved = info.committed;
            usage->BytesReservedMaximum = info.committed;
            usage->Entries = nullptr;
            usage->AddedEntries = nullptr;
            usage->RemovedEntries = nullptr;
            return ST_SUCCESS;
        }
    }
    return ST_INVALID_HANDLE;
}

static WINAPI ULONG tt_RtlCreateTagHeap(HANDLE heap, ULONG flags, const WCHAR *tag_prefix, const WCHAR *tag_names)
{
    (void)flags;
    if (!is_valid_heap_handle(heap)) return 0;
    struct TagName25 { WCHAR buf[25]; };
    auto scan_tag = [](const WCHAR *s, WCHAR *out24, size_t *out_n, const WCHAR **next_out) -> bool {
        size_t n = 0;
        const WCHAR *q = s;
        for (;;) {
            size_t chunk = 0;
            if (!tt_safe_wcsnlen(q, 256, &chunk)) return false;
            if (n < 24u) {
                size_t take = 24u - n;
                if (chunk < take) take = chunk;
                if (take && !tt_peek_copy(out24 + n, q, take * sizeof(WCHAR))) return false;
                n += take;
            }
            if (chunk < 256u) {
                out24[n] = 0;
                *out_n = n;
                if (next_out) *next_out = q + chunk + 1;
                return true;
            }
            q += chunk;
        }
    };
    WCHAR prefix[25] = {};
    size_t pfx_len = 0;
    if (tag_prefix && !scan_tag(tag_prefix, prefix, &pfx_len, nullptr)) return 0;

    std::vector<TagName25> names;
    if (tag_names) {
        const WCHAR *p = tag_names;
        uint16_t first = 0;
        if (!tt_peek_u16(p, &first)) return 0;
        if (first == '!') {
            /* "!Prefix" resets or sets default prefix; skip '!' */
            if (!scan_tag(p + 1, prefix, &pfx_len, &p)) return 0;
        }
        /* Multi-sz list of tag names terminated by double NUL */
        for (;;) {
            uint16_t ch = 0;
            if (!tt_peek_u16(p, &ch)) return 0;
            if (ch == 0) break;
            if (names.size() >= MAX_WIN32_HEAP_TAG_INDEX) return 0;
            WCHAR nm[25] = {};
            size_t nm_len = 0;
            if (!scan_tag(p, nm, &nm_len, &p)) return 0;
            if (!tt::try_vec_grow(names, names.size() + 1u)) return 0;
            TagName25 tag = {};
            if (pfx_len) memcpy(tag.buf, prefix, pfx_len * sizeof(WCHAR));
            size_t rem = 24u - pfx_len;
            size_t nm_copy = nm_len > rem ? rem : nm_len;
            if (nm_copy) memcpy(tag.buf + pfx_len, nm, nm_copy * sizeof(WCHAR));
            tag.buf[pfx_len + nm_copy] = 0;
            names.push_back(tag);
        }
    }
    if (names.empty()) {
        if (!tt::try_vec_grow(names, 1u)) return 0;
        TagName25 tag = {};
        if (pfx_len) memcpy(tag.buf, prefix, (pfx_len + 1u) * sizeof(WCHAR));
        else { tag.buf[0] = 'T'; tag.buf[1] = 'a'; tag.buf[2] = 'g'; tag.buf[3] = 0; }
        names.push_back(tag);
    }

    /* Pre-allocate guest tag strings outside g_heap_extra_lock (avoids lock-order inversion with process heap). */
    std::vector<HeapTagRecord> added;
    if (!tt::try_vec_grow(added, names.size())) return 0;
    for (const auto &nm : names) {
        WCHAR *gstr = (WCHAR *)tt_heap_alloc(25u * sizeof(WCHAR), true);
        if (!gstr) {
            for (auto &a : added) tt_heap_free(a.guest_name);
            return 0;
        }
        memcpy(gstr, nm.buf, sizeof(nm.buf));
        HeapTagRecord rec = {};
        rec.guest_name = gstr;
        added.push_back(rec);
    }

    ULONG first_index = 0;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_heap_extra_lock);
        if (added.size() <= MAX_WIN32_HEAP_TAG_INDEX) {
            auto it = g_heap_tags.find(heap);
            if (it != g_heap_tags.end()) {
                HeapTagTable &tbl = it->second;
                if (tbl.tags.size() <= MAX_WIN32_HEAP_TAG_INDEX - added.size() &&
                    tt::try_vec_grow(tbl.tags, tbl.tags.size() + added.size())) {
                    first_index = (ULONG)(tbl.tags.size() + 1u);
                    for (auto &rec : added) tbl.tags.push_back(rec);
                    ok = true;
                }
            } else {
                HeapTagTable tbl;
                if (tt::try_vec_grow(tbl.tags, added.size()) && tt::try_hash_insert_probe(g_heap_tags)) {
                    first_index = 1u;
                    for (auto &rec : added) tbl.tags.push_back(rec);
                    g_heap_tags.emplace(heap, std::move(tbl));
                    ok = true;
                }
            }
        }
    }
    if (!ok) {
        for (auto &a : added) tt_heap_free(a.guest_name);
        return 0;
    }
    return first_index << 18; /* HEAP_TAG_SHIFT = 18 */
}

static WINAPI WCHAR *tt_RtlQueryTagHeap(HANDLE heap, ULONG flags, USHORT tag_index, BOOLEAN reset_counters, RTL_HEAP_TAG_INFO_ *tag_info)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (!is_valid_heap_handle(heap)) return nullptr;
    if (tag_info && !tt_probe_write_range(tag_info, sizeof(*tag_info), &pst)) return nullptr;
    if (tag_index == 0) return nullptr;

    RTL_HEAP_TAG_INFO_ out_info = {};
    WCHAR *name = nullptr;
    {
        tt::SysvScopedLock l(g_heap_extra_lock);
        auto it = g_heap_tags.find(heap);
        if (it == g_heap_tags.end()) return nullptr;
        if (tag_index > it->second.tags.size()) return nullptr;
        HeapTagRecord &rec = it->second.tags[tag_index - 1];
        out_info.NumberOfAllocations = rec.allocs;
        out_info.NumberOfFrees = rec.frees;
        out_info.BytesAllocated = rec.bytes;
        if (reset_counters) {
            rec.allocs = 0;
            rec.frees = 0;
            rec.bytes = 0;
        }
        name = rec.guest_name;
    }
    if (tag_info) {
        tag_info->NumberOfAllocations = out_info.NumberOfAllocations;
        tag_info->NumberOfFrees = out_info.NumberOfFrees;
        tag_info->BytesAllocated = out_info.BytesAllocated;
    }
    return name;
}

extern void tt_k32_heap_destroy_hook(HANDLE h, std::vector<void *> *to_free);
void tt_ntdll_heap_destroy_hook(HANDLE h, std::vector<void *> *to_free)
{
    if (!h) return;
    decltype(g_heap_tags.begin()->second.tags) moved_tags;
    {
        tt::SysvScopedLock l(g_heap_extra_lock);
        auto it = g_heap_tags.find(h);
        if (it != g_heap_tags.end()) {
            moved_tags = std::move(it->second.tags);
            g_heap_tags.erase(it);
        }
        g_heap_protected.erase(h);
    }
    if (to_free) {
        size_t need = 0;
        if (tt::checked_add(to_free->size(), moved_tags.size(), &need) && tt::try_vec_grow(*to_free, need)) {
            for (auto &rec : moved_tags)
                if (rec.guest_name) to_free->push_back(rec.guest_name);
        }
    } else {
        for (auto &rec : moved_tags)
            if (rec.guest_name) tt_heap_free(rec.guest_name);
    }
    tt_k32_heap_destroy_hook(h, to_free);
}

/* ================================================================== Locks & Critical Sections */

namespace {

struct RTL_PROCESS_LOCK_INFORMATION_ {
    void  *Address;
    USHORT Type;
    USHORT CreatorBackTraceIndex;
    HANDLE OwningThread;
    LONG   LockCount;
    ULONG  ContentionCount;
    ULONG  EntryCount;
    LONG   RecursionCount;
    ULONG  NumberOfWaitingShared;
    ULONG  NumberOfWaitingExclusive;
};
static_assert(sizeof(RTL_PROCESS_LOCK_INFORMATION_) == (TT_64 ? 0x30 : 0x24), "RTL_PROCESS_LOCK_INFORMATION size");

struct RTL_PROCESS_LOCKS_ {
    ULONG NumberOfLocks;
    RTL_PROCESS_LOCK_INFORMATION_ Locks[1];
};
static_assert(offsetof(RTL_PROCESS_LOCKS_, Locks) == (TT_64 ? 8 : 4), "RTL_PROCESS_LOCKS.Locks");

bool g_early_cs_event_creation = false;

} // namespace

static WINAPI NTSTATUS tt_RtlQueryProcessLockInformation(RTL_DEBUG_INFO_ *buf)
{
    NTSTATUS pst = 0;
    if (!buf) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(buf, sizeof(RTL_DEBUG_INFO_), &pst)) return pst;
    if (buf->ViewBaseClient != buf || buf->ViewSize < sizeof(RTL_DEBUG_INFO_)) return ST_INVALID_PARAMETER;

    NTSTATUS alloc_err = ST_NO_MEMORY;
    RTL_PROCESS_LOCKS_ *locks = (RTL_PROCESS_LOCKS_ *)tt_dbg_buf_alloc(buf, offsetof(RTL_PROCESS_LOCKS_, Locks), &alloc_err);
    if (!locks) return alloc_err;
    locks->NumberOfLocks = 0;
    buf->Locks = locks;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP void tt_RtlCheckForOrphanedCriticalSections(HANDLE thread)
{
    if (!thread) return;
    struct TBI_ {
        NTSTATUS ExitStatus;
        void *TebBaseAddress;
        void *UniqueProcess;
        void *UniqueThread;
        ULONG_PTR AffinityMask;
        LONG Priority;
        LONG BasePriority;
    } tbi{};
    API(qit, "ntdll", NtQueryInformationThread,
        NTSTATUS (WINAPI *NtQueryInformationThread_t)(HANDLE, ULONG, void *, ULONG, ULONG *));
    if (!qit) return;
    ULONG ret_len = 0;
    if (qit(thread, 0 /* ThreadBasicInformation */, &tbi, (ULONG)sizeof(tbi), &ret_len) < 0)
        return;
    /* Without AppVerifier active, no orphaned critical section exception is raised. */
    (void)tbi.UniqueThread;
}

static WINAPI void tt_RtlEnableEarlyCriticalSectionEventCreation(void)
{
    __atomic_store_n(&g_early_cs_event_creation, true, __ATOMIC_RELEASE);
}

static WINAPI TT_NOSP void tt_RtlpNotOwnerCriticalSection(void *cs)
{
    ULONG_PTR arg = (ULONG_PTR)cs;
    tt_RaiseException(0xC0000264u /* STATUS_RESOURCE_NOT_OWNED */, 0, 1, &arg);
}

/* ================================================================== Legacy Timer Queue */

typedef void (WINAPI *WAITORTIMER_FN)(void *, BOOLEAN);

static WINAPI NTSTATUS tt_RtlDeleteTimerQueue(HANDLE queue)
{
    API(fn, "ntdll", RtlDeleteTimerQueueEx, NTSTATUS (WINAPI *RtlDeleteTimerQueueEx_t)(HANDLE, HANDLE));
    return fn ? fn(queue, nullptr) : ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_RtlSetTimer(HANDLE queue, HANDLE *out_timer, WAITORTIMER_FN cb, void *ctx, DWORD due_time, DWORD period, ULONG flags)
{
    API(fn, "ntdll", RtlCreateTimer,
        NTSTATUS (WINAPI *RtlCreateTimer_t)(HANDLE, HANDLE *, WAITORTIMER_FN, void *, DWORD, DWORD, ULONG));
    return fn ? fn(queue, out_timer, cb, ctx, due_time, period, flags) : ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_RtlCancelTimer(HANDLE queue, HANDLE timer)
{
    API(fn, "ntdll", RtlDeleteTimer, NTSTATUS (WINAPI *RtlDeleteTimer_t)(HANDLE, HANDLE, HANDLE));
    return fn ? fn(queue, timer, nullptr) : ST_NOT_SUPPORTED;
}

/* ================================================================== Secure Memory Cache Callbacks */

namespace {

typedef NTSTATUS (WINAPI *SECURE_MEM_CB)(void *, SIZE_T);
typedef BOOLEAN  (WINAPI *SECURE_MEM_BOOL_CB)(void *, SIZE_T);
struct SecureMemCbEntry {
    void *cb;
    bool returns_boolean;
};
pthread_mutex_t g_sec_mem_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<SecureMemCbEntry> g_sec_mem_cbs;

} // namespace

NTSTATUS tt_secure_mem_cache_register(void *callback, bool returns_boolean)
{
    if (!callback || !tt_code_callable(callback)) return ST_INVALID_PARAMETER;
    tt::SysvScopedLock l(g_sec_mem_lock);
    for (SecureMemCbEntry &existing : g_sec_mem_cbs) {
        if (existing.cb == callback) {
            existing.returns_boolean = returns_boolean;
            return ST_SUCCESS;
        }
    }
    if (!tt::try_vec_grow(g_sec_mem_cbs, g_sec_mem_cbs.size() + 1u)) return ST_NO_MEMORY;
    g_sec_mem_cbs.push_back({ callback, returns_boolean });
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlRegisterSecureMemoryCacheCallback(SECURE_MEM_CB callback)
{
    return tt_secure_mem_cache_register((void *)callback, false);
}

[[gnu::noinline]] bool tt_secure_mem_cache_deregister(void *callback)
{
    if (!callback) return false;
    tt::SysvScopedLock l(g_sec_mem_lock);
    for (auto it = g_sec_mem_cbs.begin(); it != g_sec_mem_cbs.end(); ++it) {
        if (it->cb == callback) {
            g_sec_mem_cbs.erase(it);
            return true;
        }
    }
    return false;
}

static WINAPI BOOLEAN tt_RtlFlushSecureMemoryCache(void *addr, SIZE_T len)
{
    auto *snap = new (std::nothrow) std::vector<SecureMemCbEntry>();
    if (!snap) return FALSE;
    bool snap_ok = true;
    {
        tt::SysvScopedLock l(g_sec_mem_lock);
        if (!tt::try_vec_grow(*snap, g_sec_mem_cbs.size())) snap_ok = false;
        else *snap = g_sec_mem_cbs;
    }
    if (!snap_ok || snap->empty()) { delete snap; return FALSE; }
    auto drop = [](void *p) { delete static_cast<std::vector<SecureMemCbEntry> *>(p); };
    bool any_flushed = false;
    {
        tt::UnwindUndo undo(snap, drop);
        for (const SecureMemCbEntry &entry : *snap) {
            if (!tt_code_callable(entry.cb)) continue;
            if (entry.returns_boolean) {
                BOOLEAN ok = FALSE;
                {
                    tt::AppCall app;
                    ok = ((SECURE_MEM_BOOL_CB)entry.cb)(addr, len);
                }
                if (ok != 0) any_flushed = true;
            } else {
                NTSTATUS r = ST_UNSUCCESSFUL;
                {
                    tt::AppCall app;
                    r = ((SECURE_MEM_CB)entry.cb)(addr, len);
                }
                if (r >= 0) any_flushed = true; /* NT_SUCCESS(r) */
            }
        }
    }
    drop(snap);
    return any_flushed ? TRUE : FALSE;
}

/* ================================================================== Win11 / Server 2025 Rtl* Process/Sync/WNF/Feature/UMS/Wow64 (210 exports) */

namespace tt_loader {
const char *apiset_resolve_host(const char *lname);
}

namespace {

constexpr NTSTATUS ST_NOT_FOUND_P        = (NTSTATUS)0xC0000225;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_P = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_NOT_SUPPORTED_P    = (NTSTATUS)0xC00000BB;

#define PAPI(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

/* ---- Data exports: RtlNtdllName & RtlpScpCfgNtdllExports ---- */
#ifdef __x86_64__
static WCHAR g_ntdll_name_buf[] = { 'n','t','d','l','l','.','d','l','l',0 };
static UNICODE_STRING g_RtlNtdllName = []() {
    UNICODE_STRING u{};
    u.Length = 18;
    u.MaximumLength = 20;
    u.Buffer = g_ntdll_name_buf;
    return u;
}();
static ULONG_PTR g_RtlpScpCfgNtdllExports[16] = {};
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct NtdllProcRtlLowData {
    UNICODE_STRING ntdll_name;
    WCHAR ntdll_name_buf[10];
    ULONG_PTR scp_cfg_exports[16];
};
#endif

/* ---- KAFFINITY_EX ---- */
struct KAFFINITY_EX_ {
    USHORT Count;
    USHORT Size;
    ULONG Reserved;
    ULONG_PTR Bitmap[1];
};

/* ---- WNF serialization group counter (state store lives in wnf.cpp) ---- */
pthread_mutex_t g_wnf_mu = PTHREAD_MUTEX_INITIALIZER;
ULONG g_wnf_serial_group = 1;

/* ---- Feature configuration store ---- */
struct FeatCfgEntry {
    ULONG feature_id = 0;
    ULONG priority = 0;
    ULONG enabled_state = 0;
    ULONG variant = 0;
    ULONG variant_payload = 0;
};
pthread_mutex_t g_feat_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<ULONG, FeatCfgEntry> g_feat_store;
ULONG64 g_feat_stamp = 1;
uintptr_t g_feat_sub_next = 0xF0000002u;

/* ---- UMS opaque objects ---- */
struct UmsListObj { HANDLE ev = nullptr; };
struct UmsCtxObj { ULONG flags = 0; void *teb = nullptr; };
pthread_mutex_t g_ums_mu = PTHREAD_MUTEX_INITIALIZER;
uintptr_t g_ums_next = 0x55000002u;
std::unordered_map<uintptr_t, std::unique_ptr<UmsListObj>> g_ums_lists;
std::unordered_map<uintptr_t, std::unique_ptr<UmsCtxObj>> g_ums_ctxs;

/* ---- Misc process/thread RTL state ---- */
pthread_mutex_t g_proc_rtl_ext_mu = PTHREAD_MUTEX_INITIALIZER;
BOOLEAN g_portable_os = FALSE;
ULONG g_proxied_pid = 0;
char g_proc_placeholder_mode = 0;
thread_local char g_thr_placeholder_mode = 0;
thread_local ULONG64 g_thr_wob_ticket = 0;
thread_local void *g_thr_subproc_tag = nullptr;
struct LIST_ENTRY_FT_ { LIST_ENTRY_FT_ *Flink, *Blink; };
static LIST_ENTRY_FT_ *g_func_table_list = nullptr;

static ULONG g_online_cpu_count = 0;
static WINAPI __attribute__((noinline, cold)) ULONG online_cpu_count_init(void)
{
    long v = sysconf(_SC_NPROCESSORS_ONLN);
    ULONG n = (v > 0 && v <= 1024) ? (ULONG)v : 1u;
    __atomic_store_n(&g_online_cpu_count, n, __ATOMIC_RELEASE);
    return n;
}
static inline __attribute__((always_inline)) ULONG online_cpu_count(void)
{
    ULONG n = __atomic_load_n(&g_online_cpu_count, __ATOMIC_ACQUIRE);
    return __builtin_expect(n != 0, 1) ? n : online_cpu_count_init();
}

} // namespace

/* ---- 1. KAFFINITY_EX (19) ---- */

static WINAPI SIZE_T tt_RtlSizeOfAffinityEx(USHORT max_groups)
{
    USHORT g = max_groups ? max_groups : 1u;
    return offsetof(KAFFINITY_EX_, Bitmap) + (SIZE_T)g * sizeof(ULONG_PTR);
}

static WINAPI TT_NOSP void tt_RtlInitializeAffinityEx(KAFFINITY_EX_ *aff)
{
    if (!aff) return;
    KAFFINITY_EX_ init = { 1, 1, 0, { 0 } };
    (void)tt_poke_copy(aff, &init, sizeof init);
}

static WINAPI void tt_RtlAddGroupAffinityEx(KAFFINITY_EX_ *aff, USHORT group, ULONG_PTR mask)
{
    if (!aff || group >= aff->Size) return;
    if (group >= aff->Count) {
        for (USHORT i = aff->Count; i <= group; i++) aff->Bitmap[i] = 0;
        aff->Count = (USHORT)(group + 1);
    }
    aff->Bitmap[group] |= mask;
}

static WINAPI void tt_RtlRemoveGroupAffinityEx(KAFFINITY_EX_ *aff, USHORT group, ULONG_PTR mask)
{
    if (!aff || group >= aff->Count) return;
    aff->Bitmap[group] &= ~mask;
}

static WINAPI void tt_RtlUpdateGroupAffinityEx(KAFFINITY_EX_ *aff, USHORT group, ULONG_PTR mask)
{
    if (!aff || group >= aff->Size) return;
    if (group >= aff->Count) {
        for (USHORT i = aff->Count; i <= group; i++) aff->Bitmap[i] = 0;
        aff->Count = (USHORT)(group + 1);
    }
    aff->Bitmap[group] = mask;
}

static WINAPI ULONG_PTR tt_RtlQueryGroupAffinityEx(const KAFFINITY_EX_ *aff, USHORT group)
{
    if (!aff || group >= aff->Count) return 0;
    return aff->Bitmap[group];
}

static WINAPI USHORT tt_RtlFirstGroupAffinityEx(const KAFFINITY_EX_ *aff, void *a2)
{
    (void)a2;
    if (!aff) return 0xFFFFu;
    for (USHORT i = 0; i < aff->Count; i++) if (aff->Bitmap[i]) return i;
    return 0xFFFFu;
}

static WINAPI void tt_RtlCopyAffinityEx(KAFFINITY_EX_ *dst, const KAFFINITY_EX_ *src)
{
    if (!dst || !src) return;
    USHORT n = std::min(dst->Size, src->Count);
    dst->Count = n ? n : 1u;
    for (USHORT i = 0; i < n; i++) dst->Bitmap[i] = src->Bitmap[i];
}

static WINAPI void tt_RtlAndAffinityEx(const KAFFINITY_EX_ *a, const KAFFINITY_EX_ *b, KAFFINITY_EX_ *out)
{
    if (!a || !b || !out) return;
    USHORT n = std::min({ a->Count, b->Count, out->Size });
    out->Count = n ? n : 1u;
    for (USHORT i = 0; i < n; i++) out->Bitmap[i] = a->Bitmap[i] & b->Bitmap[i];
}

static WINAPI void tt_RtlOrAffinityEx(const KAFFINITY_EX_ *a, const KAFFINITY_EX_ *b, KAFFINITY_EX_ *out)
{
    if (!a || !b || !out) return;
    USHORT n = std::min<USHORT>(std::max(a->Count, b->Count), out->Size);
    out->Count = n ? n : 1u;
    for (USHORT i = 0; i < n; i++) {
        ULONG_PTR av = (i < a->Count) ? a->Bitmap[i] : 0;
        ULONG_PTR bv = (i < b->Count) ? b->Bitmap[i] : 0;
        out->Bitmap[i] = av | bv;
    }
}

static WINAPI void tt_RtlXorAffinityEx(const KAFFINITY_EX_ *a, const KAFFINITY_EX_ *b, KAFFINITY_EX_ *out)
{
    if (!a || !b || !out) return;
    USHORT n = std::min<USHORT>(std::max(a->Count, b->Count), out->Size);
    out->Count = n ? n : 1u;
    for (USHORT i = 0; i < n; i++) {
        ULONG_PTR av = (i < a->Count) ? a->Bitmap[i] : 0;
        ULONG_PTR bv = (i < b->Count) ? b->Bitmap[i] : 0;
        out->Bitmap[i] = av ^ bv;
    }
}

static WINAPI void tt_RtlSubtractAffinityEx(const KAFFINITY_EX_ *a, const KAFFINITY_EX_ *b, KAFFINITY_EX_ *out)
{
    if (!a || !b || !out) return;
    USHORT n = std::min(a->Count, out->Size);
    out->Count = n ? n : 1u;
    for (USHORT i = 0; i < n; i++) {
        ULONG_PTR bv = (i < b->Count) ? b->Bitmap[i] : 0;
        out->Bitmap[i] = a->Bitmap[i] & ~bv;
    }
}

static WINAPI void tt_RtlComplementAffinityEx(const KAFFINITY_EX_ *a, KAFFINITY_EX_ *out)
{
    if (!a || !out) return;
    USHORT n = std::min(a->Count, out->Size);
    out->Count = n ? n : 1u;
    for (USHORT i = 0; i < n; i++) out->Bitmap[i] = ~a->Bitmap[i];
}

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static WINAPI TT_NOSP ULONG tt_RtlCountSetBitsAffinityEx(const KAFFINITY_EX_ *aff)
{
    if (!aff) return 0;
    ULONG cnt = 0;
    for (USHORT i = 0; i < aff->Count; i++) cnt += (ULONG)tt_popcount64((uint64_t)aff->Bitmap[i]);
    return cnt;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlIsEmptyAffinityEx(const KAFFINITY_EX_ *aff)
{
    return tt_RtlCountSetBitsAffinityEx(aff) == 0 ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlIsEqualAffinityEx(const KAFFINITY_EX_ *a, const KAFFINITY_EX_ *b)
{
    if (!a || !b) return FALSE;
    USHORT n = std::max(a->Count, b->Count);
    for (USHORT i = 0; i < n; i++) {
        ULONG_PTR av = (i < a->Count) ? a->Bitmap[i] : 0;
        ULONG_PTR bv = (i < b->Count) ? b->Bitmap[i] : 0;
        if (av != bv) return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlIsSubsetAffinityEx(const KAFFINITY_EX_ *sub, const KAFFINITY_EX_ *sup)
{
    if (!sub || !sup) return FALSE;
    for (USHORT i = 0; i < sub->Count; i++) {
        ULONG_PTR sv = (i < sup->Count) ? sup->Bitmap[i] : 0;
        if ((sub->Bitmap[i] & ~sv) != 0) return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlIsSingleGroupAffinityEx(const KAFFINITY_EX_ *aff, void *a2)
{
    (void)a2;
    if (!aff) return FALSE;
    ULONG groups = 0;
    for (USHORT i = 0; i < aff->Count; i++) if (aff->Bitmap[i]) groups++;
    return groups == 1 ? TRUE : FALSE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlIsMultipleProcessorAffinityEx(const KAFFINITY_EX_ *aff)
{
    return tt_RtlCountSetBitsAffinityEx(aff) > 1u ? TRUE : FALSE;
}

/* ---- 2. Sync / SRW / CS / RCU / FLS / TLS (21) ---- */

static WINAPI void tt_RtlAcquireReleaseSRWLockExclusive(void *srw)
{
    PAPI(acq, "ntdll", RtlAcquireSRWLockExclusive, WINAPI void (*RtlAcquireSRWLockExclusive_t)(void *));
    PAPI(rel, "ntdll", RtlReleaseSRWLockExclusive, WINAPI void (*RtlReleaseSRWLockExclusive_t)(void *));
    if (acq && rel && srw) { acq(srw); rel(srw); }
}

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern void tt_srw_convert_excl_to_shared(void *srw);
static WINAPI __attribute__((noinline, cold)) void srw_convert_excl_to_shared_slow_ms(void *srw)
{
    tt_srw_convert_excl_to_shared(srw);
}
static WINAPI TT_NOSP void tt_RtlConvertSRWLockExclusiveToShared(void *srw)
{
    if (__builtin_expect(!srw, 0)) return;
    uint32_t *s = (uint32_t *)srw;
    uint32_t v = 1u; /* SRW_EXCL */
    if (__builtin_expect(__atomic_compare_exchange_n(s, &v, 1u << 16 /* SRW_SHARED_ONE */, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 1))
        return;
    srw_convert_excl_to_shared_slow_ms(srw);
}

static WINAPI TT_NOSP BOOLEAN tt_RtlTryConvertSRWLockSharedToExclusiveOrRelease(void *srw)
{
    if (__builtin_expect(!srw, 0)) return FALSE;
    uint32_t *s = (uint32_t *)srw;
    for (;;) {
        uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
        uint32_t sh = v & (0xFFFFu << 16);
        if (sh == (1u << 16)) {
            uint32_t nv = (v & ~((0xFFFFu << 16) | 4u /* SRW_RTURN */ | 8u /* SRW_WBARRIER */)) | 1u /* SRW_EXCL */;
            if (__atomic_compare_exchange_n(s, &v, nv, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return TRUE;
            continue;
        }
        if (sh > (1u << 16)) {
            if (__atomic_compare_exchange_n(s, &v, v - (1u << 16), true, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
                return FALSE;
            continue;
        }
        return FALSE;
    }
}

static WINAPI TT_NOSP void tt_RtlUpdateClonedSRWLock(void *srw, ULONG shared)
{
    NTSTATUS pst = 0;
    if (!srw || !tt_probe_write_range(srw, sizeof(void *), &pst)) return;
    uintptr_t v = shared ? (uintptr_t)(1u << 16) /* SRW_SHARED_ONE */ : (uintptr_t)1u /* SRW_EXCL */;
    if (!tt_poke_copy(srw, &v, sizeof v)) return;
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

static WINAPI void tt_RtlWakeAddressAllNoFence(const void *addr)
{
    PAPI(fn, "ntdll", RtlWakeAddressAll, WINAPI void (*RtlWakeAddressAll_t)(const void *));
    if (fn) fn(addr);
}

static WINAPI void tt_RtlWakeAddressSingleNoFence(const void *addr)
{
    PAPI(fn, "ntdll", RtlWakeAddressSingle, WINAPI void (*RtlWakeAddressSingle_t)(const void *));
    if (fn) fn(addr);
}

static WINAPI BOOLEAN tt_RtlBarrierForDelete(void *bar, ULONG flags)
{
    PAPI(fn, "ntdll", RtlBarrier, WINAPI BOOLEAN (*RtlBarrier_t)(void *, ULONG));
    return fn ? fn(bar, flags) : FALSE;
}

extern "C" BOOLEAN tt_peb_lock_try_acquire(void);
static void *g_peb_try_cs_cached;
static BOOL (WINAPI *g_peb_try_enter_fn)(void *);
static WINAPI __attribute__((noinline, cold)) BOOLEAN peb_lock_try_slow_ms(void)
{
    if (!__atomic_load_n(&g_peb_try_enter_fn, __ATOMIC_ACQUIRE)) {
        static void *s_tecs = nullptr;
        auto fn = (BOOL (WINAPI *)(void *))tt_cached_builtin(&s_tecs, "kernel32", "TryEnterCriticalSection");
        if (fn) __atomic_store_n(&g_peb_try_enter_fn, fn, __ATOMIC_RELEASE);
    }
    BOOLEAN ok = tt_peb_lock_try_acquire();
    if (tt_peb) {
        void *p = nullptr;
        NTSTATUS pst = 0;
        if (tt_peek_ptr(tt_peb + PEB_FastPebLock, &p) && p && tt_probe_write_range(p, 40, &pst))
            __atomic_store_n(&g_peb_try_cs_cached, p, __ATOMIC_RELEASE);
    }
    return ok;
}
static WINAPI TT_NOSP BOOLEAN tt_RtlTryAcquirePebLock(void)
{
    uint8_t *teb = tt_teb();
    uint8_t *peb = teb ? *(uint8_t *volatile *)(teb + TEB_Peb) : tt_peb;
    auto fn = __atomic_load_n(&g_peb_try_enter_fn, __ATOMIC_ACQUIRE);
    void *cached = __atomic_load_n(&g_peb_try_cs_cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(peb == tt_peb && peb != nullptr && fn != nullptr && cached != nullptr, 1)) {
        void *p = *(void *volatile *)(peb + PEB_FastPebLock);
        if (__builtin_expect(p == cached, 1))
            return fn(p) ? TRUE : FALSE;
    }
    return peb_lock_try_slow_ms();
}

static WINAPI HANDLE tt_RtlQueryCriticalSectionOwner(const void *cs, BOOLEAN exact)
{
    (void)exact;
    if (!cs) return nullptr;
    /* OwningThread is at offsetof(RTL_CRITICAL_SECTION, OwningThread): +16 on x64, +12 on i386 */
    void *owner = nullptr;
    if (!tt_peek_ptr((const uint8_t *)cs + (TT_64 ? 16 : 12), &owner)) return nullptr;
    return (HANDLE)owner;
}

static WINAPI LONG tt_RtlGetCriticalSectionRecursionCount(const void *cs)
{
    if (!cs) return 0;
    /* RecursionCount is at offset +12 on x64, +8 on i386 */
    uint32_t rc = 0;
    if (!tt_peek_u32((const uint8_t *)cs + (TT_64 ? 12 : 8), &rc)) return 0;
    return (LONG)rc;
}

struct RTL_CS_ {
    void *DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
};
static_assert(sizeof(RTL_CS_) == (TT_64 ? 40 : 24), "RTL_CRITICAL_SECTION size");
static_assert(offsetof(RTL_CS_, OwningThread) == (TT_64 ? 16 : 12), "RTL_CRITICAL_SECTION.OwningThread");
static_assert(offsetof(RTL_CS_, LockSemaphore) == (TT_64 ? 24 : 16), "RTL_CRITICAL_SECTION.LockSemaphore");

static WINAPI TT_NOSP void tt_RtlUpdateClonedCriticalSection(void *cs_ptr)
{
    NTSTATUS pst = 0;
    if (!cs_ptr || !tt_probe_write_range(cs_ptr, sizeof(RTL_CS_), &pst)) return;
    RTL_CS_ snap = {};
    if (!tt_peek_copy(&snap, cs_ptr, sizeof snap)) return;
    uint8_t *teb = tt_thread_has_teb() ? tt_teb() : nullptr;
    DWORD tid = teb ? (DWORD)*(const ULONG_PTR *)(teb + TEB_ClientId + sizeof(ULONG_PTR)) : 0;
    RTL_CS_ upd = {};
    upd.DebugInfo = (void *)(LONG_PTR)-1;
    upd.LockCount = -2;
    upd.RecursionCount = 1;
    upd.OwningThread = (HANDLE)(uintptr_t)tid;
    /* LockSemaphore low 32 bits is Titania's CS_FUTEX word (1 = locked, no waiters). */
    uint32_t futex_locked = 1u;
    memcpy(&upd.LockSemaphore, &futex_locked, sizeof futex_locked);
    upd.SpinCount = snap.SpinCount;
    if (!tt_poke_copy(cs_ptr, &upd, sizeof upd)) return;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (teb) *(ULONG *)(teb + (TT_64 ? 0x6C : 0x38)) += 1u;
}

static constexpr uint32_t RCU_STRIPES = 16u;
static constexpr size_t RCU_CACHE_SLOTS = 64u;
struct alignas(64) RcuStripe {
    uint32_t readers[2] = { 0, 0 };
};
struct alignas(64) RcuLookupStripe {
    uint32_t active = 0;
};
struct alignas(64) RcuDomain {
    alignas(64) uint64_t epoch = 0;
    alignas(64) uint32_t refs = 1; /* 1 for map ownership, +1 per active ReadLock/ReadUnlock/Synchronize */
    alignas(64) uint32_t waiting[2] = { 0, 0 };
    uint32_t drain_seq[2] = { 0, 0 };
    alignas(64) uint32_t sync_lock = 0; /* 0 = free, 1 = held, 2 = held with waiters */
    RcuDomain *next_retired = nullptr;
    RcuStripe stripes[RCU_STRIPES];
};
struct RcuCacheSlot {
    uint32_t seq = 0; /* odd while writer updates key/dom */
    void *key = nullptr;
    RcuDomain *dom = nullptr;
};
static pthread_mutex_t g_rtl_rcu_alloc_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_rwlock_t g_rtl_rcu_dom_rw = PTHREAD_RWLOCK_INITIALIZER;
static std::unordered_set<void *> g_rtl_rcu_allocs;
static std::unordered_map<void *, RcuDomain *> g_rtl_rcu_domains;
alignas(64) static RcuCacheSlot g_rtl_rcu_cache[RCU_CACHE_SLOTS];
alignas(64) static RcuLookupStripe g_rcu_lookup[RCU_STRIPES];

static WINAPI __attribute__((noinline, cold)) uint32_t rcu_stripe_init_slow(void)
{
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    return ((tid * 2654435761u) >> 16) & (RCU_STRIPES - 1u);
}

static inline uint32_t rcu_stripe_idx(void)
{
    static thread_local uint32_t tls_stripe = UINT32_MAX;
    uint32_t s = tls_stripe;
    if (__builtin_expect(s == UINT32_MAX, 0)) {
        s = rcu_stripe_init_slow();
        tls_stripe = s;
    }
    return s;
}

static inline size_t rcu_cache_slot(void *domain)
{
    uintptr_t v = (uintptr_t)domain;
    return (size_t)(((v >> 4) * 2654435761u) & (RCU_CACHE_SLOTS - 1u));
}

static bool rcu_domain_is_idle(const RcuDomain *d)
{
    if (__atomic_load_n(&d->sync_lock, __ATOMIC_ACQUIRE) != 0u) return false;
    if (__atomic_load_n(&d->waiting[0], __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&d->waiting[1], __ATOMIC_ACQUIRE) != 0u)
        return false;
    for (uint32_t s = 0; s < RCU_STRIPES; s++) {
        if (__atomic_load_n(&d->stripes[s].readers[0], __ATOMIC_ACQUIRE) != 0u ||
            __atomic_load_n(&d->stripes[s].readers[1], __ATOMIC_ACQUIRE) != 0u)
            return false;
    }
    return true;
}

static inline bool rcu_domain_try_addref(RcuDomain *d)
{
    uint32_t cur = __atomic_load_n(&d->refs, __ATOMIC_RELAXED);
    while (cur > 0u) {
        if (__atomic_compare_exchange_n(&d->refs, &cur, cur + 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return true;
    }
    return false;
}

static inline void rcu_domain_addref(RcuDomain *d)
{
    __atomic_add_fetch(&d->refs, 1u, __ATOMIC_RELAXED);
}

static bool rcu_wait_lookups_quiesce(void)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const int saved_errno = errno;
    for (uint32_t s = 0; s < RCU_STRIPES; s++) {
        uint32_t v;
        uint32_t spins = 0;
        long wait_ns = 50000;
        while ((v = __atomic_load_n(&g_rcu_lookup[s].active, __ATOMIC_ACQUIRE)) != 0u) {
            if (tt_process_only_exiter()) {
                errno = saved_errno;
                return false;
            }
            if (spins < 64u) {
                __builtin_ia32_pause();
                ++spins;
            } else {
                struct timespec ts = { 0, wait_ns };
                syscall(SYS_futex, &g_rcu_lookup[s].active, FUTEX_WAIT_PRIVATE, v, &ts, nullptr, 0);
                if (wait_ns < 200000) wait_ns *= 2;
            }
        }
    }
    errno = saved_errno;
    return true;
}

static WINAPI __attribute__((noinline, cold)) void rcu_domain_finish_free(RcuDomain *d)
{
    if (rcu_wait_lookups_quiesce() && rcu_domain_is_idle(d))
        delete d;
}

static inline void rcu_domain_release(RcuDomain *d)
{
    if (!d) return;
    if (__atomic_sub_fetch(&d->refs, 1u, __ATOMIC_ACQ_REL) == 0u)
        rcu_domain_finish_free(d);
}

static RcuDomain *g_rcu_retired_head = nullptr;
static void rcu_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_rcu_domain_drain_hook, rcu_drain_retired)

static void rcu_repush_retired(void *p)
{
    auto *list = static_cast<RcuDomain *>(p);
    if (!list) return;
    RcuDomain *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    RcuDomain *head = __atomic_load_n(&g_rcu_retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_rcu_retired_head, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rcu_domain_drain_hook);
}

static WINAPI __attribute__((noinline, cold)) void rcu_drain_retired_slow(void)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rcu_domain_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, rcu_repush_retired, /*at_end=*/true);
    RcuDomain *list = nullptr;
    {
        tt::NoSuspend ns;
        list = __atomic_exchange_n(&g_rcu_retired_head, (RcuDomain *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    if (!list) { repush.end(); return; }
    if (!rcu_wait_lookups_quiesce()) {
        tt::NoSuspend ns;
        repush.held(nullptr);
        rcu_repush_retired(list);
        repush.end();
        return;
    }
    while (list) {
        RcuDomain *cur = list;
        {
            tt::NoSuspend ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        if (rcu_domain_is_idle(cur))
            delete cur;
    }
    repush.end();
}
static void rcu_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_rcu_retired_head, __ATOMIC_ACQUIRE), 1)) return;
    rcu_drain_retired_slow();
}

static void rcu_domain_retire(RcuDomain *d)
{
    RcuDomain *head = __atomic_load_n(&g_rcu_retired_head, __ATOMIC_RELAXED);
    do { d->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_rcu_retired_head, &head, d, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rcu_domain_drain_hook);
}

static void rcu_domain_release_cb(void *p)
{
    RcuDomain *d = static_cast<RcuDomain *>(p);
    if (!d) return;
    if (__atomic_sub_fetch(&d->refs, 1u, __ATOMIC_ACQ_REL) == 0u)
        rcu_domain_retire(d);
}

static WINAPI __attribute__((noinline, cold)) RcuDomain *rcu_domain_get_slow(void *domain, bool create, tt::UnwindUndo *ref_undo = nullptr)
{
    {
        tt::SysvScopedRdLock l(g_rtl_rcu_dom_rw);
        auto it = g_rtl_rcu_domains.find(domain);
        if (it != g_rtl_rcu_domains.end()) {
            rcu_domain_addref(it->second);
            if (ref_undo) ref_undo->held(it->second);
            return it->second;
        }
    }
    if (!create) return nullptr;
    tt::SysvScopedWrLock l(g_rtl_rcu_dom_rw);
    auto it = g_rtl_rcu_domains.find(domain);
    if (it != g_rtl_rcu_domains.end()) {
        rcu_domain_addref(it->second);
        if (ref_undo) ref_undo->held(it->second);
        return it->second;
    }
    RcuDomain *d = new (std::nothrow) RcuDomain();
    if (!d) return nullptr;
    if (!tt::try_hash_insert_probe(g_rtl_rcu_domains)) {
        delete d;
        return nullptr;
    }
    d->refs = 2u; /* 1 for map ownership + 1 for caller */
    g_rtl_rcu_domains[domain] = d;
    RcuCacheSlot &s = g_rtl_rcu_cache[rcu_cache_slot(domain)];
    if (__atomic_load_n(&s.dom, __ATOMIC_RELAXED) == nullptr) {
        uint32_t seq = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
        __atomic_store_n(&s.seq, seq + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&s.key, domain, __ATOMIC_RELAXED);
        __atomic_store_n(&s.dom, d, __ATOMIC_RELAXED);
        __atomic_store_n(&s.seq, seq + 2u, __ATOMIC_RELEASE);
    }
    if (ref_undo) ref_undo->held(d);
    return d;
}

static inline RcuDomain *rcu_domain_get(void *domain, bool create, tt::UnwindUndo *ref_undo = nullptr)
{
    uint32_t lstripe = rcu_stripe_idx();
    RcuDomain *hit = nullptr;
    tt_nosuspend_enter();
    __atomic_add_fetch(&g_rcu_lookup[lstripe].active, 1u, __ATOMIC_SEQ_CST);
    RcuCacheSlot &s = g_rtl_rcu_cache[rcu_cache_slot(domain)];
    uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect((seq1 & 1u) == 0u, 1)) {
        void *k = __atomic_load_n(&s.key, __ATOMIC_RELAXED);
        RcuDomain *d = __atomic_load_n(&s.dom, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t seq2 = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
        if (__builtin_expect(seq1 == seq2 && d != nullptr && k == domain, 1)) {
            if (rcu_domain_try_addref(d)) {
                hit = d;
                if (ref_undo) ref_undo->held(d);
            }
        }
    }
    __atomic_sub_fetch(&g_rcu_lookup[lstripe].active, 1u, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
    if (__builtin_expect(hit != nullptr, 1))
        return hit;
    return rcu_domain_get_slow(domain, create, ref_undo);
}

extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */

static void rcu_sync_unlock(void *p)
{
    RcuDomain *d = (RcuDomain *)p;
    if (!d) return;
    __atomic_store_n(&d->waiting[0], 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&d->waiting[1], 0u, __ATOMIC_RELAXED);
    if (__atomic_exchange_n(&d->sync_lock, 0u, __ATOMIC_RELEASE) == 2u)
        tt_wake_syscall(SYS_futex, &d->sync_lock, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
}

static WINAPI void *tt_RtlRcuAllocate(SIZE_T size)
{
    rcu_drain_retired();
    void *p = tt_heap_alloc(size ? size : 1, true);
    if (!p) return nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_rtl_rcu_alloc_mu);
        ok = tt::try_hash_insert_probe(g_rtl_rcu_allocs);
        if (ok) g_rtl_rcu_allocs.insert(p);
    }
    if (!ok) {
        tt_heap_free(p);
        return nullptr;
    }
    return p;
}
static WINAPI void tt_RtlRcuFree(void *p)
{
    rcu_drain_retired();
    if (!p) return;
    bool owned = false;
    { tt::SysvScopedLock l(g_rtl_rcu_alloc_mu); owned = (g_rtl_rcu_allocs.erase(p) != 0); }
    if (!owned) return;
    RcuDomain *d = nullptr;
    {
        tt::SysvScopedWrLock l(g_rtl_rcu_dom_rw);
        auto it = g_rtl_rcu_domains.find(p);
        if (it != g_rtl_rcu_domains.end()) {
            d = it->second;
            g_rtl_rcu_domains.erase(it);
            RcuCacheSlot &s = g_rtl_rcu_cache[rcu_cache_slot(p)];
            if (__atomic_load_n(&s.key, __ATOMIC_RELAXED) == p) {
                uint32_t seq = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
                __atomic_store_n(&s.seq, seq + 1u, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_RELEASE);
                __atomic_store_n(&s.key, nullptr, __ATOMIC_RELAXED);
                __atomic_store_n(&s.dom, nullptr, __ATOMIC_RELAXED);
                __atomic_store_n(&s.seq, seq + 2u, __ATOMIC_RELEASE);
            }
        }
    }
    if (d) rcu_domain_release(d);
    tt_heap_free(p);
}
static WINAPI __attribute__((noinline, cold)) void rcu_wake_drain_slow(uint32_t *drain_seq)
{
    __atomic_add_fetch(drain_seq, 1u, __ATOMIC_SEQ_CST);
    tt_wake_syscall(SYS_futex, drain_seq, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
}
static WINAPI TT_NOSP void *tt_RtlRcuReadLock(void *domain)
{
    RcuDomain *d = rcu_domain_get(domain, true);
    if (!d) return nullptr;
    uint32_t stripe = rcu_stripe_idx();
    uint64_t e;
    for (;;) {
        e = __atomic_load_n(&d->epoch, __ATOMIC_ACQUIRE);
        uint32_t idx = (uint32_t)(e & 1u);
        __atomic_add_fetch(&d->stripes[stripe].readers[idx], 1u, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&d->epoch, __ATOMIC_SEQ_CST) == e) {
            rcu_domain_release(d);
            return (void *)(uintptr_t)(((stripe << 1) | idx) + 1u);
        }
        if (__atomic_sub_fetch(&d->stripes[stripe].readers[idx], 1u, __ATOMIC_SEQ_CST) == 0u &&
            __atomic_load_n(&d->waiting[idx], __ATOMIC_SEQ_CST)) {
            rcu_wake_drain_slow(&d->drain_seq[idx]);
        }
    }
}
static WINAPI TT_NOSP void tt_RtlRcuReadUnlock(void *domain, void *token)
{
    uintptr_t tval = (uintptr_t)token;
    if (tval == 0u || tval > 2u * RCU_STRIPES) return;
    RcuDomain *d = rcu_domain_get(domain, false);
    if (!d) return;
    uint32_t code = (uint32_t)(tval - 1u);
    uint32_t idx = code & 1u;
    uint32_t stripe = code >> 1;
    uint32_t *cnt = &d->stripes[stripe].readers[idx];
    uint32_t cur = __atomic_load_n(cnt, __ATOMIC_RELAXED);
    for (;;) {
        if (cur == 0u) {
            rcu_domain_release(d);
            return;
        }
        if (__atomic_compare_exchange_n(cnt, &cur, cur - 1u, true, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
            if (cur == 1u && __atomic_load_n(&d->waiting[idx], __ATOMIC_SEQ_CST)) {
                rcu_wake_drain_slow(&d->drain_seq[idx]);
            }
            rcu_domain_release(d);
            return;
        }
    }
}
static WINAPI void tt_RtlRcuSynchronize(void *domain)
{
    auto do_sync = [&](RcuDomain *d, tt::UnwindUndo *u) {
        uint32_t c = 0;
        tt_nosuspend_enter();
        bool locked = __atomic_compare_exchange_n(&d->sync_lock, &c, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
        if (locked && u) u->held(d);
        tt_nosuspend_leave();
        while (!locked) {
            tt_nosuspend_enter();
            c = __atomic_exchange_n(&d->sync_lock, 2u, __ATOMIC_ACQUIRE);
            if (c == 0u) {
                locked = true;
                if (u) u->held(d);
            }
            tt_nosuspend_leave();
            if (!locked) {
                uintptr_t prev_futex = tt_blocked_futex;
                tt_blocked_futex = (uintptr_t)&d->sync_lock;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (__atomic_load_n(&d->sync_lock, __ATOMIC_RELAXED) == 2u)
                    tt_wait_syscall(SYS_futex, &d->sync_lock, FUTEX_WAIT_PRIVATE, 2u, nullptr, nullptr, 0);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            }
        }
        auto sum_readers = [&](uint32_t i) -> uint32_t {
            uint32_t total = 0;
            for (uint32_t s = 0; s < RCU_STRIPES; s++)
                total += __atomic_load_n(&d->stripes[s].readers[i], __ATOMIC_SEQ_CST);
            return total;
        };
        auto drain = [&](uint32_t i) {
            for (;;) {
                if (sum_readers(i) == 0u) break;
                uint32_t seq = __atomic_load_n(&d->drain_seq[i], __ATOMIC_SEQ_CST);
                __atomic_store_n(&d->waiting[i], 1u, __ATOMIC_SEQ_CST);
                if (sum_readers(i) == 0u) {
                    __atomic_store_n(&d->waiting[i], 0u, __ATOMIC_RELAXED);
                    break;
                }
                tt_wait_syscall(SYS_futex, &d->drain_seq[i], FUTEX_WAIT_PRIVATE, seq, nullptr, nullptr, 0);
                __atomic_store_n(&d->waiting[i], 0u, __ATOMIC_RELAXED);
            }
        };
        uint64_t old_e = __atomic_load_n(&d->epoch, __ATOMIC_RELAXED);
        uint32_t idx = (uint32_t)(old_e & 1u);
        /* Finish any prior grace period left unfinished by a terminated synchronizer before flipping epoch. */
        drain(idx ^ 1u);
        __atomic_store_n(&d->epoch, old_e + 1u, __ATOMIC_SEQ_CST);
        drain(idx);
        tt_nosuspend_enter();
        if (u) u->end();
        rcu_sync_unlock(d);
        tt_nosuspend_leave();
    };
    if (tt_thread_has_teb()) {
        tt_undo_left();
        tt::UnwindUndo ref_undo(nullptr, rcu_domain_release_cb, /*at_end=*/true);
        RcuDomain *d = rcu_domain_get(domain, false, &ref_undo);
        if (!d) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            return;
        }
        tt::UnwindUndo sync_undo(nullptr, rcu_sync_unlock, /*at_end=*/true);
        do_sync(d, &sync_undo);
        tt_nosuspend_enter();
        ref_undo.end();
        bool last = (__atomic_sub_fetch(&d->refs, 1u, __ATOMIC_ACQ_REL) == 0u);
        tt_nosuspend_leave();
        if (last) rcu_domain_finish_free(d);
    } else {
        RcuDomain *d = rcu_domain_get(domain, false);
        if (!d) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            return;
        }
        do_sync(d, nullptr);
        rcu_domain_release(d);
    }
}

static WINAPI NTSTATUS tt_RtlFlsAllocEx(void *cb, ULONG flags, ULONG *idx)
{
    (void)flags;
    PAPI(fn, "ntdll", RtlFlsAlloc, WINAPI NTSTATUS (*RtlFlsAlloc_t)(void *, ULONG *));
    return fn ? fn(cb, idx) : ST_NOT_SUPPORTED_P;
}

extern "C" WINAPI bool tt_thread_has_teb_ms(void);

static WINAPI TT_NOSP NTSTATUS tt_RtlTlsAlloc(ULONG *index)
{
    KeepLastError keep;
    NTSTATUS pst = 0;
    if (!index) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(index, sizeof *index, &pst)) return pst;
    PAPI(fn, "kernel32", TlsAlloc, WINAPI DWORD (*TlsAlloc_t)(void));
    DWORD idx = fn ? fn() : 0xFFFFFFFFu;
    if (idx == 0xFFFFFFFFu) return ST_NO_MEMORY;
    if (!tt_poke_copy(index, &idx, sizeof idx)) {
        PAPI(ffn, "kernel32", TlsFree, WINAPI BOOL (*TlsFree_t)(DWORD));
        if (ffn) ffn(idx);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_RtlTlsFree(ULONG idx)
{
    KeepLastError keep;
    PAPI(fn, "kernel32", TlsFree, WINAPI BOOL (*TlsFree_t)(DWORD));
    return (fn && fn(idx)) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlTlsSetValue(ULONG idx, void *val)
{
    KeepLastError keep;
    PAPI(fn, "kernel32", TlsSetValue, WINAPI BOOL (*TlsSetValue_t)(DWORD, void *));
    return (fn && fn(idx, val)) ? TRUE : FALSE;
}

/* ---- 3. WNF (11) ---- */

static WINAPI ULONG tt_RtlAllocateWnfSerializationGroup(void)
{
    tt::ScopedLock l(g_wnf_mu);
    return g_wnf_serial_group++;
}

static WINAPI BOOLEAN tt_RtlEqualWnfChangeStamps(ULONG a, ULONG b) { return a == b ? TRUE : FALSE; }

extern NTSTATUS tt_wnf_rtl_publish(uint64_t state_name, const void *type_id, const void *buf,
                                   ULONG len, const void *scope, bool check_stamp, ULONG match_stamp);
extern NTSTATUS tt_wnf_rtl_query(ULONG *stamp_out, uint64_t state_name, void *cb, void *ctx,
                                 const void *type_id, const void *scope);

static WINAPI NTSTATUS tt_RtlPublishWnfStateData(ULONG64 state_name, const void *type_id, const void *buf,
                                                 ULONG len, const void *scope)
{
    return tt_wnf_rtl_publish(state_name, type_id, buf, len, scope, false, 0);
}

static WINAPI NTSTATUS tt_RtlTestAndPublishWnfStateData(ULONG64 state_name, const void *type_id, const void *buf,
                                                        ULONG len, const void *scope, ULONG match_stamp)
{
    return tt_wnf_rtl_publish(state_name, type_id, buf, len, scope, true, match_stamp);
}

static WINAPI NTSTATUS tt_RtlQueryWnfStateDataWithExplicitScope(ULONG *stamp_out, ULONG64 state_name,
                                                                void *cb, void *ctx, const void *type_id,
                                                                const void *scope)
{
    return tt_wnf_rtl_query(stamp_out, state_name, cb, ctx, type_id, scope);
}

static WINAPI NTSTATUS tt_RtlQueryWnfStateData(ULONG *stamp_out, ULONG64 state_name, void *cb,
                                               void *ctx, const void *type_id)
{
    return tt_wnf_rtl_query(stamp_out, state_name, cb, ctx, type_id, nullptr);
}

static WINAPI TT_NOSP NTSTATUS tt_RtlQueryWnfMetaNotification(ULONG64 state_name, ULONG *flags, void *a3, void *a4)
{
    (void)state_name; (void)a3; (void)a4;
    if (flags) {
        ULONG z = 0;
        if (!tt_poke_copy(flags, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlRegisterForWnfMetaNotification(ULONG64 state_name, ULONG flags, void *cb, void *ctx, void *a5)
{ (void)state_name; (void)flags; (void)cb; (void)ctx; (void)a5; return ST_SUCCESS; }

static WINAPI NTSTATUS tt_RtlWaitForWnfMetaNotification(ULONG64 state_name, ULONG flags, const int64_t *timeout, void *a4, void *a5)
{ (void)state_name; (void)flags; (void)timeout; (void)a4; (void)a5; return ST_SUCCESS; }

static WINAPI NTSTATUS tt_RtlUnsubscribeWnfNotificationWithCompletionCallback(void *sub, void *cb, void *ctx)
{ (void)sub; (void)cb; (void)ctx; return ST_SUCCESS; }

static WINAPI void tt_RtlWnfDllUnloadCallback(void *dll_base) { (void)dll_base; }

/* ---- 4. Feature Configuration & Toggles (18) ---- */

static WINAPI TT_NOSP NTSTATUS tt_RtlQueryFeatureConfiguration(ULONG feat_id, ULONG cfg_type, ULONG64 *stamp, void *cfg)
{
    (void)cfg_type;
    NTSTATUS pst = 0;
    if (stamp && !tt_probe_write_range(stamp, sizeof *stamp, &pst)) return pst;
    if (cfg && !tt_probe_write_range(cfg, 12, &pst)) return pst;
    ULONG64 st_val = 0;
    bool found = false;
    ULONG out[3] = {};
    {
        tt::ScopedLock l(g_feat_mu);
        st_val = g_feat_stamp;
        auto it = g_feat_store.find(feat_id);
        if (it != g_feat_store.end()) {
            found = true;
            out[0] = it->second.feature_id;
            out[1] = (it->second.priority & 0xFu) | ((it->second.enabled_state & 3u) << 4) | ((it->second.variant & 0x3Fu) << 8);
            out[2] = it->second.variant_payload;
        }
    }
    if (stamp && !tt_poke_copy(stamp, &st_val, sizeof st_val)) return ST_ACCESS_VIOLATION;
    if (!found) return ST_NOT_FOUND_P;
    if (cfg && !tt_poke_copy(cfg, out, sizeof out)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlQueryAllFeatureConfigurations(ULONG cfg_type, ULONG64 *stamp, void *cfgs, SIZE_T *count)
{
    (void)cfg_type; (void)cfgs;
    NTSTATUS pst = 0;
    if (stamp && !tt_probe_write_range(stamp, sizeof *stamp, &pst)) return pst;
    if (count && !tt_probe_write_range(count, sizeof *count, &pst)) return pst;
    ULONG64 st_val = 0;
    {
        tt::ScopedLock l(g_feat_mu);
        st_val = g_feat_stamp;
    }
    if (stamp && !tt_poke_copy(stamp, &st_val, sizeof st_val)) return ST_ACCESS_VIOLATION;
    SIZE_T z = 0;
    if (count && !tt_poke_copy(count, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI ULONG64 tt_RtlQueryFeatureConfigurationChangeStamp(void)
{
    tt::ScopedLock l(g_feat_mu);
    return g_feat_stamp;
}

static WINAPI NTSTATUS tt_RtlSetFeatureConfigurations(const ULONG64 *prev_stamp, ULONG cfg_type,
                                                     const void *updates, SIZE_T count)
{
    (void)prev_stamp; (void)cfg_type; (void)updates; (void)count;
    tt::ScopedLock l(g_feat_mu);
    g_feat_stamp++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlOverwriteFeatureConfigurationBuffer(ULONG cfg_type, const void *buf, ULONG len, ULONG flags)
{
    (void)cfg_type; (void)buf; (void)len; (void)flags;
    tt::ScopedLock l(g_feat_mu);
    g_feat_stamp++;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlRegisterFeatureConfigurationChangeNotification(void *cb, void *ctx, ULONG64 *stamp, void **reg)
{
    (void)cb; (void)ctx;
    NTSTATUS pst = 0;
    if (!reg) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(reg, sizeof *reg, &pst)) return pst;
    if (stamp && !tt_probe_write_range(stamp, sizeof *stamp, &pst)) return pst;
    ULONG64 st_val = 0;
    void *reg_val = nullptr;
    {
        tt::ScopedLock l(g_feat_mu);
        st_val = g_feat_stamp;
        reg_val = (void *)((g_feat_sub_next += 4u) | 2u);
    }
    if (stamp && !tt_poke_copy(stamp, &st_val, sizeof st_val)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(reg, &reg_val, sizeof reg_val)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI void tt_RtlUnregisterFeatureConfigurationChangeNotification(void *reg) { (void)reg; }
static WINAPI NTSTATUS tt_RtlNotifyFeatureUsage(const void *report) { return report ? ST_SUCCESS : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS tt_RtlSubscribeForFeatureUsageNotification(const void *subs, SIZE_T count) { (void)subs; (void)count; return ST_SUCCESS; }
static WINAPI void tt_RtlUnsubscribeFromFeatureUsageNotifications(const void *subs, SIZE_T count) { (void)subs; (void)count; }
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryFeatureUsageNotificationSubscriptions(void *subs, SIZE_T *count)
{
    if (subs && !count) return ST_INVALID_PARAMETER;
    if (count) {
        SIZE_T z = 0;
        if (!tt_poke_copy(count, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryInternalFeatureConfiguration(ULONG id, ULONG type, ULONG64 *stamp, void *cfg)
{ return tt_RtlQueryFeatureConfiguration(id, type, stamp, cfg); }
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryAllInternalFeatureConfigurations(ULONG type, ULONG64 *stamp, void *cfgs, SIZE_T *count)
{ return tt_RtlQueryAllFeatureConfigurations(type, stamp, cfgs, count); }
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryAllInternalRuntimeFeatureConfigurations(ULONG64 *stamp, void *cfgs, SIZE_T *count, void *a4, void *a5)
{ (void)a4; (void)a5; return tt_RtlQueryAllFeatureConfigurations(0, stamp, cfgs, count); }
static WINAPI TT_NOSP NTSTATUS tt_RtlGetFeatureToggleConfiguration(const void *id, void *out, void *a3, void *a4)
{
    (void)id; (void)a3; (void)a4;
    if (out) {
        ULONG z = 0;
        if (!tt_poke_copy(out, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_NOT_FOUND_P;
}
static WINAPI ULONG64 tt_RtlGetFeatureTogglesChangeToken(void) { return tt_RtlQueryFeatureConfigurationChangeStamp(); }
static WINAPI NTSTATUS tt_RtlNotifyFeatureToggleUsage(const void *id, ULONG flags, void *a3, void *a4) { (void)id; (void)flags; (void)a3; (void)a4; return ST_SUCCESS; }
static WINAPI BOOLEAN tt_RtlIsFeatureEnabledForEnterprise(ULONG feat_id) { (void)feat_id; return FALSE; }

/* ---- 5. UMS (13) ---- */

static WINAPI NTSTATUS tt_RtlCreateUmsCompletionList(void **out)
{
    NTSTATUS pst = 0;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    std::unique_ptr<UmsListObj> o(new (std::nothrow) UmsListObj());
    if (!o) return ST_NO_MEMORY;
    {
        KeepLastError keep;
        PAPI(ce, "kernel32", CreateEventW, WINAPI HANDLE (*CreateEventW_t)(void *, BOOL, BOOL, const WCHAR *));
        if (ce) o->ev = ce(nullptr, TRUE, FALSE, nullptr);
    }
    uintptr_t id = 0;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(g_ums_mu);
        if (tt::try_hash_insert_probe(g_ums_lists)) {
            id = (g_ums_next += 4u) | 2u;
            g_ums_lists[id] = std::move(o);
            ins_ok = true;
        }
    }
    if (!ins_ok) {
        if (o && o->ev) {
            KeepLastError keep;
            PAPI(ch, "kernel32", CloseHandle, WINAPI BOOL (*CloseHandle_t)(HANDLE));
            if (ch) ch(o->ev);
        }
        return ST_NO_MEMORY;
    }
    void *val = (void *)id;
    if (!tt_poke_copy(out, &val, sizeof val)) {
        std::unique_ptr<UmsListObj> gone;
        {
            tt::SysvScopedLock l(g_ums_mu);
            auto it = g_ums_lists.find(id);
            if (it != g_ums_lists.end()) {
                gone = std::move(it->second);
                g_ums_lists.erase(it);
            }
        }
        if (gone && gone->ev) {
            KeepLastError keep;
            PAPI(ch, "kernel32", CloseHandle, WINAPI BOOL (*CloseHandle_t)(HANDLE));
            if (ch) ch(gone->ev);
        }
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDeleteUmsCompletionList(void *list)
{
    std::unique_ptr<UmsListObj> o;
    {
        tt::SysvScopedLock l(g_ums_mu);
        auto it = g_ums_lists.find((uintptr_t)list);
        if (it == g_ums_lists.end()) return ST_INVALID_PARAMETER;
        o = std::move(it->second);
        g_ums_lists.erase(it);
    }
    if (o && o->ev) {
        KeepLastError keep;
        PAPI(ch, "kernel32", CloseHandle, WINAPI BOOL (*CloseHandle_t)(HANDLE));
        if (ch) ch(o->ev);
    }
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlDequeueUmsCompletionListItems(void *list, ULONG timeout, void **out_item)
{
    (void)list; (void)timeout;
    if (out_item) {
        void *nil = nullptr;
        if (!tt_poke_copy(out_item, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetUmsCompletionListEvent(void *list, HANDLE *ev_out)
{
    NTSTATUS pst = 0;
    if (!ev_out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ev_out, sizeof *ev_out, &pst)) return pst;
    HANDLE nil = nullptr;
    if (!tt_poke_copy(ev_out, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    HANDLE ev = nullptr;
    {
        tt::ScopedLock l(g_ums_mu);
        auto it = g_ums_lists.find((uintptr_t)list);
        if (it == g_ums_lists.end()) return ST_INVALID_PARAMETER;
        ev = it->second->ev;
    }
    if (!tt_poke_copy(ev_out, &ev, sizeof ev)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCreateUmsThreadContext(void **out)
{
    NTSTATUS pst = 0;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    std::unique_ptr<UmsCtxObj> o(new (std::nothrow) UmsCtxObj());
    if (!o) return ST_NO_MEMORY;
    uintptr_t id = 0;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(g_ums_mu);
        if (tt::try_hash_insert_probe(g_ums_ctxs)) {
            id = (g_ums_next += 4u) | 2u;
            g_ums_ctxs[id] = std::move(o);
            ins_ok = true;
        }
    }
    if (!ins_ok) return ST_NO_MEMORY;
    void *val = (void *)id;
    if (!tt_poke_copy(out, &val, sizeof val)) {
        tt::SysvScopedLock l(g_ums_mu);
        g_ums_ctxs.erase(id);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDeleteUmsThreadContext(void *ctx)
{
    tt::SysvScopedLock l(g_ums_mu);
    auto it = g_ums_ctxs.find((uintptr_t)ctx);
    if (it == g_ums_ctxs.end()) return ST_INVALID_PARAMETER;
    g_ums_ctxs.erase(it);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlEnterUmsSchedulingMode(void *params) { (void)params; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlExecuteUmsThread(void *ctx) { (void)ctx; return ST_NOT_SUPPORTED_P; }
static WINAPI void *tt_RtlGetCurrentUmsThread(void) { return nullptr; }
static WINAPI void *tt_RtlGetNextUmsListItem(void *item) { (void)item; return nullptr; }
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryUmsThreadInformation(void *ctx, ULONG cls, void *buf, ULONG len, ULONG *ret)
{
    (void)ctx; (void)cls; (void)buf; (void)len;
    if (ret) {
        ULONG z = 0;
        if (!tt_poke_copy(ret, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_NOT_SUPPORTED_P;
}
static WINAPI NTSTATUS tt_RtlSetUmsThreadInformation(void *ctx, ULONG cls, void *buf, ULONG len)
{ (void)ctx; (void)cls; (void)buf; (void)len; return ST_NOT_SUPPORTED_P; }
static WINAPI BOOLEAN tt_RtlUmsThreadYield(void *param) { (void)param; return FALSE; }

/* ---- 6. BootStatus / Placeholder / AvailableCpus / System (44) ---- */

static WINAPI TT_NOSP NTSTATUS tt_RtlCheckBootStatusIntegrity(HANDLE h, BOOLEAN *ok)
{
    (void)h;
    if (ok) {
        BOOLEAN v = TRUE;
        if (!tt_poke_copy(ok, &v, sizeof v)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlCheckSystemBootStatusIntegrity(BOOLEAN *ok)
{
    if (ok) {
        BOOLEAN v = TRUE;
        if (!tt_poke_copy(ok, &v, sizeof v)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlGetSystemBootStatus(ULONG item, void *buf, ULONG len, ULONG *ret)
{
    static const uint8_t size[] = { 4, 4, 1, 1, 1, 1, 1, 0x20, 1, 1, 4, 4, 4, 0x14, 0x40, 1, 0x20, 4, 0xC };   /* recorded, sweep310 */
    if (!TT_64 || item >= sizeof size) return ST_INVALID_PARAMETER;
    if (!item && len < 4) return ST_BUFFER_TOO_SMALL_P;   /* (only recorded for item 0) */
    const ULONG n = std::min<ULONG>(len, size[item]);
    if (buf && n && !tt_poke_zero(buf, n)) return ST_ACCESS_VIOLATION;
    if (ret && !tt_poke_copy(ret, &n, sizeof n)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlGetSystemBootStatusEx(ULONG item, void *buf, ULONG len)
{
    (void)item;
    if (buf && len && !tt_poke_zero(buf, len)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlSetSystemBootStatus(ULONG item, const void *buf, ULONG len, ULONG *ret)
{
    (void)item; (void)buf;
    if (ret && !tt_poke_copy(ret, &len, sizeof len)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlSetSystemBootStatusEx(ULONG item, const void *buf, ULONG len)
{ return tt_RtlSetSystemBootStatus(item, buf, len, nullptr); }
static WINAPI NTSTATUS tt_RtlRestoreBootStatusDefaults(HANDLE h) { (void)h; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlRestoreSystemBootStatusDefaults(void) { return ST_SUCCESS; }
static WINAPI TT_NOSP NTSTATUS tt_RtlCheckPortableOperatingSystem(BOOLEAN *is_portable)
{
    NTSTATUS pst = 0;
    if (!is_portable) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(is_portable, sizeof *is_portable, &pst)) return pst;
    BOOLEAN val = FALSE;
    {
        tt::ScopedLock l(g_proc_rtl_ext_mu);
        val = g_portable_os;
    }
    if (!tt_poke_copy(is_portable, &val, sizeof val)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlSetPortableOperatingSystem(BOOLEAN is_portable)
{
    tt::ScopedLock l(g_proc_rtl_ext_mu);
    g_portable_os = is_portable ? TRUE : FALSE;
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_RtlIsCloudFilesPlaceholder(ULONG file_attr, ULONG reparse_tag)
{ return (file_attr & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) && (reparse_tag & 0xFFFF0FFFu) == 0x9000001Au; }
static WINAPI BOOLEAN tt_RtlIsPartialPlaceholder(ULONG file_attr, ULONG reparse_tag)
{ (void)reparse_tag; return (file_attr & 0x00440000u /* FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | _RECALL_ON_OPEN */) != 0; }
static WINAPI TT_NOSP NTSTATUS tt_RtlIsPartialPlaceholderFileHandle(HANDLE h, BOOLEAN *is_partial)
{
    {
        tt::Ref r; DWORD rights = 0;
        if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_FILE, r, &rights)) return st;
        if (!tt_rights_all(rights, 0x0080u /* FILE_READ_ATTRIBUTES */)) return ST_ACCESS_DENIED;
    }
    const BOOLEAN no = FALSE;
    tt_guest_write(is_partial, &no, sizeof no);
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlIsPartialPlaceholderFileInfo(const void *info, ULONG cls, BOOLEAN *is_partial)
{
    NTSTATUS pst = 0;
    if (!is_partial) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(is_partial, sizeof *is_partial, &pst)) return pst;
    if (!info) return ST_INVALID_PARAMETER;
    size_t attr_off = 0;
    int tag_off = -1;
    switch (cls) {
    case 1:  /* FileDirectoryInformation */          attr_off = 56; break;
    case 2:  /* FileFullDirectoryInformation */
    case 3:  /* FileBothDirectoryInformation */
    case 37: /* FileIdBothDirectoryInformation */
    case 38: /* FileIdFullDirectoryInformation */    attr_off = 56; tag_off = 64; break;
    case 35: /* FileAttributeTagInformation */       attr_off = 0;  tag_off = 4; break;
    case 60: /* FileIdExtdDirectoryInformation */
    case 63: /* FileIdExtdBothDirectoryInformation */
    case 80: /* FileIdAllExtdDirectoryInformation */
    case 81: /* FileIdAllExtdBothDirectoryInformation */ attr_off = 56; tag_off = 68; break;
    default:
        /* Win11 26100: out-of-range (>= FileMaximumInformation) -> STATUS_INVALID_INFO_CLASS, else STATUS_NOT_SUPPORTED. */
        return (cls >= 84u) ? (NTSTATUS)0xC0000003u : (NTSTATUS)0xC00000BBu;
    }
    ULONG attrs = 0, tag = 0;
    if (!tt_probe_read_val((const ULONG *)((const uint8_t *)info + attr_off), &attrs, &pst)) return pst;
    if (tag_off >= 0 && !tt_probe_read_val((const ULONG *)((const uint8_t *)info + (size_t)tag_off), &tag, &pst)) return pst;
    *is_partial = tt_RtlIsPartialPlaceholder(attrs, tag);
    return ST_SUCCESS;
}
static constexpr size_t TEB_PHCM_OFF        = TT_64 ? 0x0280 : 0x0174;
static constexpr size_t PEB_PHCM_OFF        = TT_64 ? 0x07B0 : 0x0468;
static constexpr size_t TEB_PROXIED_PID_OFF = TT_64 ? 0x028C : 0x0180;
static constexpr size_t TEB_WORK_ON_BEHALF_OFF = TT_64 ? 0x02B8 : 0x019C;
static constexpr size_t TEB_SUBPROC_TAG_OFF = TT_64 ? 0x1720 : 0x0F60;
static WINAPI char tt_RtlQueryThreadPlaceholderCompatibilityMode(void)
{
    if (tt_thread_has_teb()) return *(const volatile char *)(tt_teb() + TEB_PHCM_OFF);
    return g_thr_placeholder_mode;
}
static WINAPI char tt_RtlSetThreadPlaceholderCompatibilityMode(char mode)
{
    if ((unsigned char)mode > 2u) return (char)-1 /* PHCM_ERROR_INVALID_PARAMETER */;
    if (tt_thread_has_teb()) {
        volatile char *p = (volatile char *)(tt_teb() + TEB_PHCM_OFF);
        char prev = *p;
        *p = mode;
        return prev;
    }
    char prev = g_thr_placeholder_mode;
    g_thr_placeholder_mode = mode;
    return prev;
}
static WINAPI char tt_RtlSetProcessPlaceholderCompatibilityMode(char mode)
{
    if ((unsigned char)mode > 2u) return (char)-1 /* PHCM_ERROR_INVALID_PARAMETER */;
    uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    uint8_t prev_u8 = 0;
    if (peb && tt_peek_u8(peb + PEB_PHCM_OFF, &prev_u8) && tt_poke_copy(peb + PEB_PHCM_OFF, &mode, 1)) {
#if !TT_64
        if (peb == tt_peb) tt_peb64_store_u8(PEB64_PlaceholderCompatibilityMode, (uint8_t)mode);
#endif
        return (char)prev_u8;
    }
    tt::ScopedLock l(g_proc_rtl_ext_mu);
    char prev = g_proc_placeholder_mode;
    g_proc_placeholder_mode = mode;
    return prev;
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS validate_query_cpus_proc_other(HANDLE proc)
{
    tt::Ref r;
    DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(proc, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */ | 0x0400u /* PROCESS_QUERY_INFORMATION */))
        return ST_ACCESS_DENIED;
    return ST_SUCCESS;
}
static inline __attribute__((always_inline)) NTSTATUS validate_query_cpus_proc(HANDLE proc)
{
    if (__builtin_expect(proc == (HANDLE)(LONG_PTR)-1, 1)) return ST_SUCCESS;
    return validate_query_cpus_proc_other(proc);
}

static WINAPI TT_NOSP NTSTATUS tt_RtlQueryProcessAvailableCpusCount(HANDLE proc, ULONG *count, ULONG64 *seq)
{
    NTSTATUS pst = 0;
    if (!count) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(count, sizeof *count, &pst)) return pst;
    if (seq && !tt_probe_write_range(seq, sizeof *seq, &pst)) return pst;
    if (NTSTATUS st = validate_query_cpus_proc(proc)) return st;
    ULONG n = online_cpu_count();
    if (!tt_poke_copy(count, &n, sizeof n)) return ST_ACCESS_VIOLATION;
    if (seq) {
        ULONG64 s = 1;
        if (!tt_poke_copy(seq, &s, sizeof s)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryProcessAvailableCpus(HANDLE proc, KAFFINITY_EX_ *aff, ULONG_PTR obs_seq, ULONG64 *seq)
{
    (void)obs_seq;
    NTSTATUS pst = 0;
    if (seq && !tt_probe_write_range(seq, sizeof *seq, &pst)) return pst;
    if (!aff) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(aff, sizeof *aff, &pst)) return pst;
    if (NTSTATUS st = validate_query_cpus_proc(proc)) return st;
    if (seq) {
        ULONG64 s = 1;
        if (!tt_poke_copy(seq, &s, sizeof s)) return ST_ACCESS_VIOLATION;
    }
    KAFFINITY_EX_ out;
    if (!tt_peek_copy(&out, aff, sizeof out)) return ST_ACCESS_VIOLATION;
    ULONG n = online_cpu_count();
    ULONG_PTR mask = (n >= sizeof(ULONG_PTR) * 8) ? ~(ULONG_PTR)0 : (((ULONG_PTR)1 << n) - 1u);
    out.Count = 1;
    if (out.Size == 0) out.Size = 1;
    out.Bitmap[0] = mask;
    if (!tt_poke_copy(aff, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlRegisterAvailableCpusChangeNotification(HANDLE proc, void *cb, void *ctx, void **reg)
{
    (void)proc; (void)cb; (void)ctx;
    if (!reg) return ST_INVALID_PARAMETER;
    void *tok = (void *)(uintptr_t)0xC0000002u;
    if (!tt_poke_copy(reg, &tok, sizeof tok)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI void tt_RtlUnregisterAvailableCpusChangeNotification(void *reg) { (void)reg; }

TT_COLD_FN static uintptr_t kuser_u32_slow(uintptr_t a, uintptr_t dflt)
{
    uint32_t v;
    return tt_kuser_page() && tt_peek_u32((const void *)a, &v) ? v : dflt;
}
/* a word of KUSER_SHARED_DATA, without a SysV call on the way (H9A-12) */
static inline __attribute__((always_inline)) ULONG kuser_u32(uintptr_t a, ULONG dflt)
{
    uint32_t v;
    if (__builtin_expect(__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 1) && tt_peek_u32((const void *)a, &v)) return v;
    return (ULONG)TT_COLD_CALL(kuser_u32_slow, a, dflt);
}
static WINAPI TT_NOSP ULONG tt_RtlGetActiveConsoleId(void) { return kuser_u32(0x7FFE02D8u, 1u); }
static WINAPI ULONG tt_RtlGetConsoleSessionForegroundProcessId(void) { return tt_win_id(tt_self_pid()); }
extern "C" WINAPI DWORD tt_current_cpu_rdtscp_ms(void);
static WINAPI TT_NOSP ULONG tt_RtlGetCurrentProcessorNumber(void) { return tt_current_cpu_rdtscp_ms(); }
static WINAPI ULONG tt_RtlGetCurrentServiceSessionId(void) { return 0u; }
static WINAPI TT_NOSP USHORT tt_RtlGetCurrentThreadPrimaryGroup(void)
{
    if (!tt_thread_has_teb_ms()) return 0u;
    uint16_t grp = 0u;
    return tt_peek_u16(tt_teb() + (TT_64 ? 0x1744u : 0x0F74u), &grp) ? grp : 0u;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlGetSessionProperties(ULONG flags, ULONG *props)
{
    (void)flags;
    if (!props) return ST_INVALID_PARAMETER;
    ULONG z = 0;
    if (!tt_poke_copy(props, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP ULONG tt_RtlGetSuiteMask(void) { return kuser_u32(0x7FFE02D0u, 0x100u /* VER_SUITE_SINGLEUSERTS */); }
static WINAPI __attribute__((noinline, cold)) void kuser_page_ensure_slow(void)
{
    (void)tt_kuser_page();
}
static WINAPI TT_NOSP NTSTATUS tt_RtlGetSystemGlobalData(ULONG id, void *buf, ULONG size)
{
    constexpr NTSTATUS ST_INVALID_BUFFER_SIZE = (NTSTATUS)0xC0000206u;
    if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0)) kuser_page_ensure_slow();
    auto probe_buf = [&](ULONG need) -> NTSTATUS {
        if (!buf) return ST_INVALID_PARAMETER;
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(buf, need, &pst)) return pst;
        return ST_SUCCESS;
    };
    auto copy_kuser = [&](uintptr_t off, ULONG need) -> NTSTATUS {
        if (size != need) return ST_INVALID_BUFFER_SIZE;
        NTSTATUS pst = probe_buf(need);
        if (pst != ST_SUCCESS) return pst;
        uint8_t tmp[16];
        if (!tt_peek_copy(tmp, (const void *)(uintptr_t)(0x7FFE0000u + off), need)) return (NTSTATUS)0xC0000001u;
        if (!tt_poke_copy(buf, tmp, need)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    };
    auto copy_ksys = [&](uintptr_t off) -> NTSTATUS {
        /* Win11 26100 requires strictly sizeof(ULONG64) == 8 for InterruptTime (2) and TimeZoneBias (3). */
        if (size != 8) return ST_INVALID_BUFFER_SIZE;
        NTSTATUS pst = probe_buf(8);
        if (pst != ST_SUCCESS) return pst;
        uint64_t v = tt_ksystem_time((const volatile uint32_t *)(uintptr_t)(0x7FFE0000u + off));
        if (!tt_poke_copy(buf, &v, 8)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    };
    switch (id) {
    case 1: /* GlobalDataIdRngSeedVersion */ {
        if (size != 8) return ST_INVALID_BUFFER_SIZE;
        NTSTATUS pst = probe_buf(8);
        if (pst != ST_SUCCESS) return pst;
        uint64_t v = 0;
        (void)tt_peek_copy(&v, (const void *)(uintptr_t)0x7FFE0710u, 8);
        if (!v) v = 1;
        if (!tt_poke_copy(buf, &v, 8)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 2:  /* GlobalDataIdInterruptTime */            return copy_ksys(0x008u);
    case 3:  /* GlobalDataIdTimeZoneBias */             return copy_ksys(0x020u);
    case 4:  /* GlobalDataIdImageNumberLow */           return copy_kuser(0x02Cu, 2);
    case 5:  /* GlobalDataIdImageNumberHigh */          return copy_kuser(0x02Eu, 2);
    case 6:  /* GlobalDataIdTimeZoneId */               return copy_kuser(0x240u, 4);
    case 7:  /* GlobalDataIdNtMajorVersion */           return copy_kuser(0x26Cu, 4);
    case 8:  /* GlobalDataIdNtMinorVersion */           return copy_kuser(0x270u, 4);
    case 9:  /* GlobalDataIdSystemExpirationDate */     return copy_kuser(0x2C8u, 8);
    case 10: /* GlobalDataIdKdDebuggerEnabled */        return copy_kuser(0x2D4u, 1);
    case 11: /* GlobalDataIdCyclesPerYield */           return copy_kuser(0x2D6u, 2);
    case 12: /* GlobalDataIdSafeBootMode */ {
        if (size != 1 && size != 4) return ST_INVALID_BUFFER_SIZE;
        NTSTATUS pst = probe_buf(size);
        if (pst != ST_SUCCESS) return pst;
        uint8_t sb = 0;
        (void)tt_peek_copy(&sb, (const void *)(uintptr_t)0x7FFE02ECu, 1);
        if (size == 1) return tt_poke_copy(buf, &sb, 1) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        uint32_t v = sb;
        return tt_poke_copy(buf, &v, 4) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 13: /* GlobalDataIdLastSystemRITEventTickCount */ return copy_kuser(0x2E4u, 4);
    case 14: /* GlobalDataIdConsoleSharedDataFlags */   return copy_kuser(0x2F0u, 4);
    case 15: /* GlobalDataIdNtSystemRootDrive / Root */ {
        if (size != 2 && size != 520u) return ST_INVALID_BUFFER_SIZE;
        NTSTATUS pst = probe_buf(size);
        if (pst != ST_SUCCESS) return pst;
        uint8_t tmp[520];
        if (!tt_peek_copy(tmp, (const void *)(uintptr_t)0x7FFE0030u, size)) return (NTSTATUS)0xC0000001u;
        return tt_poke_copy(buf, tmp, size) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 16: /* GlobalDataIdQpcBypassEnabled */         return copy_kuser(0x3C6u, 1);
    case 17: /* GlobalDataIdQpcData */                  return copy_kuser(0x3C6u, 2);
    case 18: /* GlobalDataIdQpcBias */                  return copy_kuser(0x3B8u, 8);
    case 19: /* GlobalDataIdConsoleSessionId */         return copy_kuser(0x2D8u, 4);
    default: return ST_INVALID_PARAMETER;
    }
}

static WINAPI BOOLEAN tt_RtlIsApiSetImplemented(const char *contract)
{
    size_t len = 0;
    if (!contract || !tt_safe_cstrnlen(contract, 256, &len) || !len) return FALSE;
    char copy[256];
    if (!tt_peek_copy(copy, contract, len)) return FALSE;
    for (size_t i = 0; i < len; i++) {
        if (copy[i] >= 'A' && copy[i] <= 'Z') copy[i] = (char)(copy[i] + 32);
    }
    copy[len] = '\0';
    return tt_loader::apiset_resolve_host(copy) != nullptr ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlIsCurrentThreadAttachExempt(void)
{
    if (!tt_thread_has_teb()) return FALSE;
    USHORT stf = *(const volatile USHORT *)(tt_teb() + TEB_SameTebFlags);
    return (stf & (TEB_STF_SKIP_THREAD_ATTACH | TEB_STF_RAN_PROCESS_INIT)) == TEB_STF_SKIP_THREAD_ATTACH ? TRUE : FALSE;
}
static WINAPI BOOLEAN tt_RtlIsMultiSessionSku(void) { return FALSE; }
static WINAPI BOOLEAN tt_RtlIsMultiUsersInSessionSku(void) { return FALSE; }
static WINAPI BOOLEAN tt_RtlIsNonEmptyDirectoryReparsePointAllowed(const UNICODE_STRING *path) { (void)path; return TRUE; }
static WINAPI BOOLEAN tt_RtlIsStateSeparationEnabled(void) { return FALSE; }
static WINAPI ULONG tt_RtlOsDeploymentState(ULONG flags)
{ (void)flags; return 1u /* OS_DEPLOYMENT_STANDARD */; }

static WINAPI NTSTATUS tt_RtlGetPersistedStateLocation(const WCHAR *src_id, const WCHAR *custom_val,
                                                       const WCHAR *def_path, ULONG type, WCHAR *out_buf,
                                                       ULONG out_bytes, ULONG *req_bytes)
{
    (void)src_id; (void)custom_val; (void)type;
    if (!def_path) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    std::u16string snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(def_path, snap, false, &oom))
        return oom ? (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */ : ST_ACCESS_VIOLATION;
    size_t n = snap.size();
    size_t need_sz = 0;
    if (!tt::checked_add(n, (size_t)1u, &need_sz) || !tt::checked_mul(need_sz, sizeof(WCHAR), &need_sz) ||
        need_sz > UINT32_MAX)
        return ST_INVALID_PARAMETER;
    ULONG need = (ULONG)need_sz;
    if (req_bytes) {
        if (!tt_probe_write_range(req_bytes, sizeof *req_bytes, &pst)) return pst;
        if (!tt_poke_copy(req_bytes, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    }
    if (!out_buf || out_bytes < need) return ST_BUFFER_TOO_SMALL_P;
    if (!tt_probe_write_range(out_buf, need, &pst)) return pst;
    if (n && !tt_poke_copy(out_buf, snap.data(), n * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
    WCHAR z = 0;
    if (!tt_poke_copy(out_buf + n, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryImageMitigationPolicy(const UNICODE_STRING *img, ULONG policy, ULONG flags, void *buf, ULONG size)
{
    (void)img; (void)policy; (void)flags;
    if (buf && size && !tt_poke_zero(buf, size)) return ST_ACCESS_VIOLATION;
    return ST_NOT_FOUND_P;
}
static WINAPI NTSTATUS tt_RtlSetImageMitigationPolicy(const UNICODE_STRING *img, ULONG policy, ULONG flags, const void *buf, ULONG size)
{ (void)img; (void)policy; (void)flags; (void)buf; (void)size; return ST_SUCCESS; }

static WINAPI NTSTATUS tt_RtlQueryModuleInformation(ULONG *info_len, ULONG size_per_mod, void *buf)
{
    /* RTL_MODULE_BASIC_INFO { ImageBase } or RTL_MODULE_EXTENDED_INFO of the kernel's modules (NtQuerySystemInformation 11) */
    struct entry { void *base; ULONG size; USHORT name; char path[256]; };
    struct module { void *section, *mapped, *base; ULONG size, flags; USHORT load, init, count, name; char path[256]; };
    constexpr ULONG head = sizeof(void *);
    static_assert(sizeof(entry) == (TT_64 ? 272 : 268) && sizeof(module) == (TT_64 ? 0x128 : 0x11C), "RTL_MODULE_EXTENDED_INFO, RTL_PROCESS_MODULE_INFORMATION");
    if (!info_len) return ST_INVALID_PARAMETER;
    if (size_per_mod != sizeof(void *) && size_per_mod != sizeof(entry)) return (NTSTATUS)0xC00000F0;   /* STATUS_INVALID_PARAMETER_2 */
    static void *s_qsi_hk;
    void *qsi_hk = tt_ntdll_hooked(&s_qsi_hk, "NtQuerySystemInformation");
    NTSTATUS st = 0; ULONG have, cap = 0, got = 0, n = 0;
    if (!tt_probe_read_val(info_len, &have, &st) || !tt_probe_write_range(info_len, sizeof *info_len, &st)) return st;
    struct qmi_sc_t { ULONG cap, got; };
    qmi_sc_t *gsc = qsi_hk ? (qmi_sc_t *)tt_heap_alloc(sizeof(qmi_sc_t), true) : nullptr;
    struct GscGuard { qmi_sc_t *p; ~GscGuard() { if (p) tt_heap_free(p); } } gsc_g{ gsc };
    if (qsi_hk) {
        if (!gsc) return (NTSTATUS)0xC0000017;
        tt::UnwindUndo undo_gsc(gsc, tt_heap_free);
        st = tt_hooked_nt(qsi_hk, 11, (void *)nullptr, (ULONG)0, &gsc->cap);
        undo_gsc.end();
        cap = gsc->cap;
    } else {
        st = tt_nt_query_system_info_internal(11, nullptr, 0, &cap);
    }
    if (st != (NTSTATUS)0xC0000004 && st != ST_SUCCESS) return st;
    uint8_t *raw_buf = nullptr;
    auto free_raw = [&](uint8_t *p) { if (!p) return; if (qsi_hk) tt_heap_free(p); else free(p); };
    struct RawGuard { uint8_t **p; bool guest; ~RawGuard() { if (*p) { if (guest) tt_heap_free(*p); else free(*p); } } } rg{ &raw_buf, qsi_hk != nullptr };
    for (int tries = 0; tries < 8; tries++) {
        if (cap < head) return (NTSTATUS)0xC0000004;
        free_raw(raw_buf);
        raw_buf = (uint8_t *)(qsi_hk ? tt_heap_alloc(cap, false) : malloc(cap));
        if (!raw_buf) return (NTSTATUS)0xC0000017;
        got = 0;
        if (qsi_hk) {
            gsc->got = 0;
            tt::UnwindUndo undo_gsc(gsc, tt_heap_free);
            tt::UnwindUndo undo_raw(raw_buf, tt_heap_free);
            st = tt_hooked_nt(qsi_hk, 11, raw_buf, cap, &gsc->got);
            undo_raw.end();
            undo_gsc.end();
            got = gsc->got;
        } else {
            st = tt_nt_query_system_info_internal(11, raw_buf, cap, &got);
        }
        if (st == ST_SUCCESS) break;
        if (st != (NTSTATUS)0xC0000004) return st;
        cap = (got > cap) ? got : (cap <= UINT32_MAX - 4096u ? cap + 4096u : 0u);
        if (!cap) return (NTSTATUS)0xC0000017;
    }
    if (st < 0) return st;
    ULONG avail = (got < cap) ? got : cap;
    if (avail < head) return (NTSTATUS)0xC0000004;
    memcpy(&n, raw_buf, sizeof n);
    if (n > (avail - head) / (ULONG)sizeof(module)) return (NTSTATUS)0xC0000004;
    if (n > UINT32_MAX / size_per_mod) return (NTSTATUS)0xC0000095;   /* STATUS_INTEGER_OVERFLOW */
    ULONG req = n * size_per_mod;
    if (!tt_poke(info_len, req)) return (NTSTATUS)0xC0000005;
    if (!buf) return ST_SUCCESS;
    if (have < req) return ST_BUFFER_TOO_SMALL_P;
    if (req && !tt_probe_write_range(buf, req, &st)) return st;
    for (ULONG i = 0; i < n; i++) {
        module m; memcpy(&m, raw_buf + head + (size_t)i * sizeof m, sizeof m);
        entry e = { m.base, m.size, m.name, {} }; memcpy(e.path, m.path, sizeof e.path);
        if (!tt_poke_copy((uint8_t *)buf + (size_t)i * size_per_mod, &e, size_per_mod))
            return (NTSTATUS)0xC0000005;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryRegistryValueWithFallback(HANDLE primary, HANDLE fallback, const UNICODE_STRING *name,
                                                             ULONG buf_len, ULONG *type, void *buf, ULONG *ret_len)
{
    NTSTATUS pst = 0;
    if (!name) return ST_INVALID_PARAMETER;
    if (type && !tt_probe_write_range(type, sizeof *type, &pst)) return pst;
    if (ret_len && !tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return pst;
    if (buf_len && buf && !tt_probe_write_range(buf, buf_len, &pst)) return pst;
    std::u16string tmp_name;
    if (!tt_probe_unicode_string(name, tmp_name, &pst)) return pst;
    UNICODE_STRING local_name{};
    local_name.Length = (USHORT)(tmp_name.size() * 2);
    local_name.MaximumLength = (USHORT)(tmp_name.size() >= 0x7FFFu ? 0xFFFEu : (tmp_name.size() + 1) * 2);
    local_name.Buffer = (WCHAR *)tmp_name.c_str();
    size_t alloc_sz = 12u + (size_t)std::min<ULONG>(buf_len, 4096u) + 64u;
    uint8_t *kvi = (uint8_t *)malloc(alloc_sz);
    if (!kvi) return (NTSTATUS)0xC0000017;
    struct KviGuard { uint8_t *p; ~KviGuard() { free(p); } } kvi_g{ kvi };
    ULONG need = 0;
    HANDLE matched = primary;
    NTSTATUS st = primary ? tt_nt_query_value_key_internal(primary, &local_name, 2, kvi, (ULONG)alloc_sz, &need) : ST_NOT_FOUND_P;
    if (st && st != (NTSTATUS)0x80000005 && st != ST_BUFFER_TOO_SMALL_P && fallback) {
        matched = fallback;
        st = tt_nt_query_value_key_internal(fallback, &local_name, 2, kvi, (ULONG)alloc_sz, &need);
    }
    if ((st == (NTSTATUS)0x80000005 || st == ST_BUFFER_TOO_SMALL_P) &&
        matched && buf && need >= 12u && need - 12u <= buf_len && need > alloc_sz) {
        uint8_t *kvi2 = (uint8_t *)malloc(need);
        if (!kvi2) return (NTSTATUS)0xC0000017;
        free(kvi_g.p);
        kvi = kvi_g.p = kvi2;
        alloc_sz = need;
        st = tt_nt_query_value_key_internal(matched, &local_name, 2, kvi, (ULONG)alloc_sz, &need);
    }
    if (st == (NTSTATUS)0x80000005 || st == ST_BUFFER_TOO_SMALL_P) {
        if (ret_len && need >= 12u) *ret_len = need - 12u;
        return st;
    }
    if (st) return st;
    ULONG vt = 0, dl = 0;
    memcpy(&vt, kvi + 4, 4);
    memcpy(&dl, kvi + 8, 4);
    if (type) *type = vt;
    if (ret_len) *ret_len = dl;
    if (!buf || buf_len < dl) return ST_BUFFER_TOO_SMALL_P;
    if (dl && 12u + (size_t)dl <= alloc_sz) memcpy(buf, kvi + 12, dl);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryResourcePolicy(ULONG flags, const void *guid, void *buf, ULONG len)
{
    (void)flags; (void)guid;
    if (buf && len && !tt_poke_zero(buf, len)) return ST_ACCESS_VIOLATION;
    return ST_NOT_FOUND_P;
}
static WINAPI ULONG tt_RtlQueryValidationRunlevel(const UNICODE_STRING *name)
{ (void)name; return 0; }
static WINAPI NTSTATUS tt_RtlSwitchedVVI(void *ver_info, ULONG type_mask, ULONG64 cond_mask)
{
    PAPI(fn, "ntdll", RtlVerifyVersionInfo, WINAPI NTSTATUS (*RtlVerifyVersionInfo_t)(void *, ULONG, ULONG64));
    return fn ? fn(ver_info, type_mask, cond_mask) : ST_SUCCESS;
}

/* ---- 7. Process / Env / Heap / Debug / Context / Enclave / Wow64 / Fiber / Misc (76 + 2 data) ---- */

static WINAPI NTSTATUS tt_RtlDeregisterSecureMemoryCacheCallback(SECURE_MEM_CB cb)
{
    if (!cb) return ST_NOT_FOUND_P;
    return tt_secure_mem_cache_deregister((void *)cb) ? ST_SUCCESS : ST_NOT_FOUND_P;
}

static WINAPI NTSTATUS tt_RtlDelayExecution(BOOLEAN alertable, const int64_t *delay)
{
    PAPI(fn, "ntdll", NtDelayExecution, WINAPI NTSTATUS (*NtDelayExecution_t)(BOOLEAN, const int64_t *));
    return fn ? fn(alertable, delay) : ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlAllocateActivationContextStack(void **stack)
{
    NTSTATUS pst = 0;
    if (!stack) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(stack, sizeof *stack, &pst)) return pst;
    void *p = tt_heap_alloc(64, true);
    if (!p) return ST_NO_MEMORY;
    if (!tt_poke_copy(stack, &p, sizeof p)) {
        tt_heap_free(p);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlPrepareForProcessCloning(void) { return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlCompleteProcessCloning(BOOLEAN is_child) { (void)is_child; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlCloneUserProcess(ULONG flags, void *proc_sd, void *thr_sd, HANDLE dbg_port, void *proc_info)
{ (void)flags; (void)proc_sd; (void)thr_sd; (void)dbg_port; (void)proc_info; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlCreateProcessReflection(HANDLE proc, ULONG flags, void *start, void *ctx, HANDLE ev, void *info)
{ (void)proc; (void)flags; (void)start; (void)ctx; (void)ev; (void)info; return ST_NOT_SUPPORTED_P; }
static WINAPI TT_NOSP NTSTATUS tt_RtlCreateUserProcessEx(const UNICODE_STRING *img, void *params, BOOLEAN inherit_handles,
                                                 const void *ext_params, void *info)
{
    struct RTL_USER_PROCESS_EXTENDED_PARAMETERS_ {
        USHORT Version;
        USHORT NodeNumber;
        void *ProcessSecurityDescriptor;
        void *ThreadSecurityDescriptor;
        HANDLE ParentProcess;
        HANDLE DebugPort;
        HANDLE TokenHandle;
        HANDLE JobHandle;
    };
    static_assert(sizeof(RTL_USER_PROCESS_EXTENDED_PARAMETERS_) == (TT_64 ? 56 : 28), "RTL_USER_PROCESS_EXTENDED_PARAMETERS");
    void *proc_sd = nullptr, *thr_sd = nullptr;
    HANDLE parent = nullptr, dbg_port = nullptr, token = nullptr;
    if (ext_params) {
        NTSTATUS pst = 0;
        RTL_USER_PROCESS_EXTENDED_PARAMETERS_ ext = {};
        if (!tt_probe_read_val((const RTL_USER_PROCESS_EXTENDED_PARAMETERS_ *)ext_params, &ext, &pst)) return pst;
        if (ext.Version != 1u) return ST_INVALID_PARAMETER;
        proc_sd = ext.ProcessSecurityDescriptor;
        thr_sd = ext.ThreadSecurityDescriptor;
        parent = ext.ParentProcess;
        dbg_port = ext.DebugPort;
        token = ext.TokenHandle;
    }
    PAPI(fn, "ntdll", RtlCreateUserProcess,
         WINAPI NTSTATUS (*RtlCreateUserProcess_t)(const UNICODE_STRING *, ULONG, void *, void *, void *, HANDLE, BOOLEAN, HANDLE, HANDLE, void *));
    return fn ? fn(img, 0x40, params, proc_sd, thr_sd, parent, inherit_handles, dbg_port, token, info) : ST_NOT_SUPPORTED_P;
}

static WINAPI NTSTATUS tt_RtlCreateProcessParametersWithTemplate(void **out, const void *tmpl, ULONG flags)
{
    struct RUPP_CURDIR_ { UNICODE_STRING DosPath; HANDLE Handle; };
    struct RUPP_DL_ { USHORT Flags, Length; ULONG TimeStamp; UNICODE_STRING DosPath; };
    struct RUPP_FULL_ {
        ULONG MaximumLength, Length, Flags, DebugFlags;
        HANDLE ConsoleHandle;
        ULONG ConsoleFlags;
        TT_PAD64(pad0)
        HANDLE StandardInput, StandardOutput, StandardError;
        RUPP_CURDIR_ CurrentDirectory;
        UNICODE_STRING DllPath, ImagePathName, CommandLine;
        PVOID Environment;
        ULONG StartingX, StartingY, CountX, CountY, CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
        TT_PAD64(pad1)
        UNICODE_STRING WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
        RUPP_DL_ CurrentDirectores[32];
        ULONG_PTR EnvironmentSize, EnvironmentVersion;
        PVOID PackageDependencyData;
        ULONG ProcessGroupId, LoaderThreads;
    };
    static_assert(offsetof(RUPP_FULL_, ImagePathName) == (TT_64 ? 0x60 : 0x38));
    static_assert(offsetof(RUPP_FULL_, Environment) == (TT_64 ? 0x80 : 0x48));
    static_assert(sizeof(RUPP_FULL_) == (TT_64 ? 0x410 : 0x2A4));

    NTSTATUS pst = 0;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    *out = nullptr;
    if (!tmpl) return ST_INVALID_PARAMETER;

    auto hdr = std::unique_ptr<RUPP_FULL_, decltype(&free)>((RUPP_FULL_ *)calloc(1, sizeof(RUPP_FULL_)), &free);
    if (!hdr) return ST_NO_MEMORY;
    constexpr size_t min_tmpl = offsetof(RUPP_FULL_, RuntimeData) + sizeof(UNICODE_STRING);
    if (!tt_probe_read_range(tmpl, min_tmpl, &pst)) return pst;
    size_t copy_len = min_tmpl;
    ULONG tlen = 0, tmax = 0;
    if (!tt_peek_copy(&tmax, tmpl, 4) || !tt_peek_copy(&tlen, (const uint8_t *)tmpl + 4, 4)) return ST_ACCESS_VIOLATION;
    if (tlen >= sizeof(RUPP_FULL_) && tt_mem_readable(tmpl, sizeof(RUPP_FULL_))) copy_len = sizeof(RUPP_FULL_);
    if (!tt_peek_copy(hdr.get(), tmpl, copy_len)) return ST_ACCESS_VIOLATION;

    const bool norm = (hdr->Flags & 1u) != 0;
    auto resolve_u = [&](UNICODE_STRING &u) -> bool {
        if (!u.Buffer) { u.Length = 0; return true; }
        if (!norm) {
            uintptr_t off = (uintptr_t)u.Buffer;
            if (off >= hdr->MaximumLength || u.Length > hdr->MaximumLength - off) return false;
            u.Buffer = (WCHAR *)((const uint8_t *)tmpl + off);
        }
        return true;
    };
    if (!resolve_u(hdr->CurrentDirectory.DosPath) || !resolve_u(hdr->DllPath) || !resolve_u(hdr->ImagePathName) ||
        !resolve_u(hdr->CommandLine) || !resolve_u(hdr->WindowTitle) || !resolve_u(hdr->DesktopInfo) ||
        !resolve_u(hdr->ShellInfo) || !resolve_u(hdr->RuntimeData))
        return ST_INVALID_PARAMETER;

    struct pp_tmpl_sc { UNICODE_STRING img, dll, curdir, cmd, title, desk, shell, rt; void *out_res; };
    tt::GuestScratch<pp_tmpl_sc> sc;
    if (!sc.ptr) return ST_NO_MEMORY;
    sc->img = hdr->ImagePathName;
    sc->dll = hdr->DllPath;
    sc->curdir = hdr->CurrentDirectory.DosPath;
    sc->cmd = hdr->CommandLine;
    sc->title = hdr->WindowTitle;
    sc->desk = hdr->DesktopInfo;
    sc->shell = hdr->ShellInfo;
    sc->rt = hdr->RuntimeData;
    sc->out_res = nullptr;

    PAPI(fn, "ntdll", RtlCreateProcessParametersEx,
         WINAPI NTSTATUS (*RtlCreateProcessParametersEx_t)(void **, const UNICODE_STRING *, const UNICODE_STRING *,
             const UNICODE_STRING *, const UNICODE_STRING *, void *, const UNICODE_STRING *,
             const UNICODE_STRING *, const UNICODE_STRING *, const UNICODE_STRING *, ULONG));
    if (!fn) return ST_NOT_SUPPORTED_P;

    tt::UnwindUndo undo_sc(sc.heap ? (void *)sc.ptr : nullptr, tt_heap_free);
    NTSTATUS st = fn(&sc->out_res, &sc->img,
                     sc->dll.Length ? &sc->dll : nullptr,
                     sc->curdir.Length ? &sc->curdir : nullptr,
                     sc->cmd.Length ? &sc->cmd : nullptr,
                     hdr->Environment,
                     sc->title.Length ? &sc->title : nullptr,
                     sc->desk.Length ? &sc->desk : nullptr,
                     sc->shell.Length ? &sc->shell : nullptr,
                     sc->rt.Length ? &sc->rt : nullptr,
                     flags);
    void *created = sc->out_res;
    undo_sc.end();
    if (st == ST_SUCCESS && created) {
        auto *res = (RUPP_FULL_ *)created;
        res->Flags = (hdr->Flags & ~1u) | (res->Flags & 1u);
        res->DebugFlags = hdr->DebugFlags;
        res->ConsoleHandle = hdr->ConsoleHandle;
        res->ConsoleFlags = hdr->ConsoleFlags;
        res->StandardInput = hdr->StandardInput;
        res->StandardOutput = hdr->StandardOutput;
        res->StandardError = hdr->StandardError;
        res->CurrentDirectory.Handle = hdr->CurrentDirectory.Handle;
        res->StartingX = hdr->StartingX;
        res->StartingY = hdr->StartingY;
        res->CountX = hdr->CountX;
        res->CountY = hdr->CountY;
        res->CountCharsX = hdr->CountCharsX;
        res->CountCharsY = hdr->CountCharsY;
        res->FillAttribute = hdr->FillAttribute;
        res->WindowFlags = hdr->WindowFlags;
        res->ShowWindowFlags = hdr->ShowWindowFlags;
        res->ProcessGroupId = hdr->ProcessGroupId;
        res->LoaderThreads = hdr->LoaderThreads;
        if (!tt_poke(out, created)) {
            PAPI(dest, "ntdll", RtlDestroyProcessParameters, WINAPI NTSTATUS (*RtlDestroyProcessParameters_t)(void *));
            if (dest) dest(created);
            return ST_ACCESS_VIOLATION;
        }
    }
    return st;
}

static WINAPI NTSTATUS tt_RtlCreateEnvironmentEx(void *src_env, void **out_env, ULONG flags)
{
    NTSTATUS pst = 0;
    if (!out_env) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out_env, sizeof *out_env, &pst)) return pst;

    constexpr ULONG ENV_TRANSLATE = 1u;
    constexpr ULONG ENV_FROM_OEM = 2u;
    constexpr ULONG ENV_EMPTY = 4u;
    constexpr NTSTATUS ST_INVALID_PARAMETER_MIX = (NTSTATUS)0xC0000030u;
    constexpr NTSTATUS ST_INVALID_PARAMETER_3 = (NTSTATUS)0xC00000F1u;

    /* Win11 26100 (S142-RP-06): reject unknown flags and FROM_OEM (0x2) without TRANSLATE (0x1) */
    if ((flags & ~(ENV_TRANSLATE | ENV_FROM_OEM | ENV_EMPTY)) ||
        ((flags & ENV_FROM_OEM) && !(flags & ENV_TRANSLATE)))
        return ST_INVALID_PARAMETER_3;

    if (flags & ENV_EMPTY) {
        if (src_env || (flags & (ENV_TRANSLATE | ENV_FROM_OEM)))
            return ST_INVALID_PARAMETER_MIX;
        void *b = tt_heap_alloc(2 * sizeof(WCHAR), true);
        if (!b) return ST_NO_MEMORY;
        *out_env = b;
        return ST_SUCCESS;
    }
    if (!src_env) {
        PAPI(fn, "ntdll", RtlCreateEnvironment, WINAPI NTSTATUS (*RtlCreateEnvironment_t)(BOOLEAN, void **));
        return fn ? fn(TRUE, out_env) : ST_NOT_SUPPORTED_P;
    }

    tt::TryBuf out;
    if (flags & ENV_TRANSLATE) {
        PAPI(mb2wc, "kernel32", MultiByteToWideChar, WINAPI int (*MultiByteToWideChar_t)(UINT, DWORD, const char *, int, WCHAR *, int));
        UINT cp = (flags & ENV_FROM_OEM) ? 1u /* CP_OEMCP */ : 0u /* CP_ACP */;
        const char *p = (const char *)src_env;
        char chunk[256];
        for (;;) {
            tt::TryBuf line;
            for (;;) {
                size_t n = 0;
                if (!tt_safe_cstrnlen(p, 65536u, &n)) return ST_ACCESS_VIOLATION;
                size_t off = 0;
                while (off < n) {
                    size_t take = std::min<size_t>(n - off, sizeof chunk);
                    if (!tt_peek_copy(chunk, p + off, take)) return ST_ACCESS_VIOLATION;
                    if (!line.append(chunk, take)) return ST_NO_MEMORY;
                    off += take;
                }
                p += n;
                if (n < 65536u) { p++; break; }
            }
            if (line.size() == 0) break;
            if (line.size() > 0x7FFFFFFFu) return ST_NO_MEMORY;
            if (mb2wc) {
                KeepLastError keep;
                int wn = mb2wc(cp, 0, (const char *)line.data(), (int)line.size(), nullptr, 0);
                if (wn <= 0) return (NTSTATUS)0xC0000001u;
                std::unique_ptr<WCHAR[], decltype(&free)> wb((WCHAR *)malloc((size_t)wn * sizeof(WCHAR)), &free);
                if (!wb) return ST_NO_MEMORY;
                int wn2 = mb2wc(cp, 0, (const char *)line.data(), (int)line.size(), wb.get(), wn);
                if (wn2 <= 0) return (NTSTATUS)0xC0000001u;
                if (!out.append(wb.get(), (size_t)wn2 * sizeof(WCHAR))) return ST_NO_MEMORY;
            } else {
                for (size_t i = 0; i < line.size(); i++) {
                    WCHAR wc = (unsigned char)line.data()[i];
                    if (!out.append(&wc, sizeof wc)) return ST_NO_MEMORY;
                }
            }
            WCHAR nul = 0;
            if (!out.append(&nul, sizeof nul)) return ST_NO_MEMORY;
        }
    } else {
        const WCHAR *p = (const WCHAR *)src_env;
        WCHAR chunk[256];
        for (;;) {
            size_t len = 0;
            for (;;) {
                size_t n = 0;
                if (!tt_safe_wcsnlen(p, 65536u, &n)) return ST_ACCESS_VIOLATION;
                size_t off = 0;
                while (off < n) {
                    size_t take = std::min<size_t>(n - off, 256u);
                    if (!tt_peek_copy(chunk, p + off, take * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
                    if (!out.append(chunk, take * sizeof(WCHAR))) return ST_NO_MEMORY;
                    off += take;
                }
                len += n;
                p += n;
                if (n < 65536u) { p++; break; }
            }
            if (len == 0) break;
            WCHAR nul = 0;
            if (!out.append(&nul, sizeof nul)) return ST_NO_MEMORY;
        }
    }
    WCHAR nul = 0;
    if (!out.append(&nul, sizeof nul)) return ST_NO_MEMORY;
    if (out.size() == sizeof(WCHAR) && !out.append(&nul, sizeof nul)) return ST_NO_MEMORY;
    void *mem = tt_heap_alloc(out.size(), false);
    if (!mem) return ST_NO_MEMORY;
    memcpy(mem, out.data(), out.size());
    *out_env = mem;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetEnvironmentStrings(WCHAR *new_env, SIZE_T size)
{
    (void)size;
    PAPI(fn, "ntdll", RtlSetCurrentEnvironment, WINAPI NTSTATUS (*RtlSetCurrentEnvironment_t)(void *, void **));
    void *prev = nullptr;
    return fn ? fn(new_env, &prev) : ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetEnvironmentVar(void **env, const WCHAR *name, SIZE_T name_len,
                                               const WCHAR *val, SIZE_T val_len)
{
    if (!name || name_len > 0x7FFEu || (val && val_len > 0x7FFEu)) return ST_INVALID_PARAMETER;
    struct sev_sc_t { UNICODE_STRING n, v; };
    tt::GuestScratch<sev_sc_t> sc;
    if (!sc.ptr) return ST_NO_MEMORY;
    sc->n.Length = sc->n.MaximumLength = (USHORT)(name_len * 2);
    sc->n.Buffer = (WCHAR *)name;
    sc->v.Length = sc->v.MaximumLength = (USHORT)(val_len * 2);
    sc->v.Buffer = (WCHAR *)val;
    PAPI(fn, "ntdll", RtlSetEnvironmentVariable,
         WINAPI NTSTATUS (*RtlSetEnvironmentVariable_t)(void **, const UNICODE_STRING *, const UNICODE_STRING *));
    if (!fn) return ST_NOT_SUPPORTED_P;
    tt::UnwindUndo undo_sc(sc.heap ? (void *)sc.ptr : nullptr, tt_heap_free);
    NTSTATUS st = fn(env, &sc->n, val ? &sc->v : nullptr);
    undo_sc.end();
    return st;
}

/* kernelbase's EncodeRemotePointer and DecodeRemotePointer are forwarders to these: an HRESULT (HRESULT_FROM_NT), and nobody
 * checks the result pointer (recorded on Windows 26100: C0000005 raised) */
static uint32_t g_remote_self_cookie;
static inline __attribute__((always_inline)) void *remote_encode_inline(void *p, uint32_t c)
{
    constexpr unsigned bits = (unsigned)(sizeof(uintptr_t) * 8u);
    unsigned s = c & (bits - 1u);
    uintptr_t v = (uintptr_t)p ^ (uintptr_t)c;
    return (void *)(s ? ((v >> s) | (v << (bits - s))) : v);
}
static inline __attribute__((always_inline)) void *remote_decode_inline(void *p, uint32_t c)
{
    constexpr unsigned bits = (unsigned)(sizeof(uintptr_t) * 8u);
    unsigned s = c & (bits - 1u);
    uintptr_t v = (uintptr_t)p;
    return (void *)((s ? ((v << s) | (v >> (bits - s))) : v) ^ (uintptr_t)c);
}
static NTSTATUS remote_cookie(HANDLE proc, ULONG *cookie)
{
    NTSTATUS st = 0;
    if (!::tt_ntdll_hooked_qip(proc, 36 /* ProcessCookie */, cookie, sizeof *cookie, nullptr, &st))
        st = ::tt_nt_query_info_process_internal(proc, 36 /* ProcessCookie */, cookie, sizeof *cookie, nullptr);
    return st ? (NTSTATUS)(st | 0x10000000 /* FACILITY_NT_BIT */) : 0;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS remote_pointer_slow(HANDLE proc, void *ptr, void **out, bool decode)
{
    ULONG cookie = 0;
    if (NTSTATUS hr = remote_cookie(proc, &cookie)) return hr;
    if (proc == (HANDLE)(LONG_PTR)-1 && !__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) && cookie != 0)
        __atomic_store_n(&g_remote_self_cookie, (uint32_t)cookie, __ATOMIC_RELEASE);
    *out = decode ? remote_decode_inline(ptr, (uint32_t)cookie) : remote_encode_inline(ptr, (uint32_t)cookie);
    return 0;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlEncodeRemotePointer(HANDLE proc, void *ptr, void **encoded)
{
    uint32_t c;
    if (__builtin_expect(proc == (HANDLE)(LONG_PTR)-1 &&
                         !__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) &&
                         (c = __atomic_load_n(&g_remote_self_cookie, __ATOMIC_ACQUIRE)) != 0, 1)) {
        *encoded = remote_encode_inline(ptr, c);
        return 0;
    }
    return remote_pointer_slow(proc, ptr, encoded, false);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlDecodeRemotePointer(HANDLE proc, void *ptr, void **decoded)
{
    uint32_t c;
    if (__builtin_expect(proc == (HANDLE)(LONG_PTR)-1 &&
                         !__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) &&
                         (c = __atomic_load_n(&g_remote_self_cookie, __ATOMIC_ACQUIRE)) != 0, 1)) {
        *decoded = remote_decode_inline(ptr, c);
        return 0;
    }
    return remote_pointer_slow(proc, ptr, decoded, true);
}

static pthread_mutex_t g_rtl_dbg_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_rtl_dbg_allocs;
static WINAPI void *tt_RtlCommitDebugInfo(void *buf, SIZE_T size)
{
    (void)buf;
    void *p = tt_heap_alloc(size ? size : 1, true);
    if (!p) return nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_rtl_dbg_mu);
        ok = tt::try_hash_insert_probe(g_rtl_dbg_allocs);
        if (ok) g_rtl_dbg_allocs.insert(p);
    }
    if (!ok) {
        tt_heap_free(p);
        return nullptr;
    }
    return p;
}
[[gnu::noinline]] static void rtl_decommit_debug_info_sysv(void *p)
{
    bool owned = false;
    { tt::SysvScopedLock l(g_rtl_dbg_mu); owned = (g_rtl_dbg_allocs.erase(p) != 0); }
    if (owned) tt_heap_free(p);
}
static WINAPI void tt_RtlDeCommitDebugInfo(void *buf, void *p, SIZE_T size)
{
    (void)buf; (void)size;
    if (!p) return;
    rtl_decommit_debug_info_sysv(p);
}
static WINAPI NTSTATUS tt_RtlSetProcessDebugInformation(HANDLE pid, ULONG flags, void *buf)
{ (void)pid; (void)flags; (void)buf; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlpQueryProcessDebugInformationRemote(void *param) { (void)param; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlpQueryProcessDebugInformationFromWow64(ULONG flags, void *buf)
{ (void)flags; (void)buf; return ST_NOT_SUPPORTED_P; }

static WINAPI BOOLEAN tt_RtlDetectHeapLeaks(void) { return FALSE; }
static WINAPI void tt_RtlFlushHeaps(void) {}
static WINAPI NTSTATUS tt_RtlHeapTrkInitialize(void *p) { (void)p; return ST_SUCCESS; }

static WINAPI TT_NOSP ULONG tt_RtlMultipleAllocateHeap(HANDLE heap, ULONG flags, SIZE_T size, ULONG count, void **array)
{
    if (!array || !count) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(void *), &bytes) || !tt_mem_writable(array, bytes)) return 0;
    PAPI(fn, "ntdll", RtlAllocateHeap, WINAPI void *(*RtlAllocateHeap_t)(HANDLE, ULONG, SIZE_T));
    PAPI(free_fn, "ntdll", RtlFreeHeap, WINAPI BOOLEAN (*RtlFreeHeap_t)(HANDLE, ULONG, void *));
    if (!fn) return 0;
    ULONG done = 0;
    for (; done < count; done++) {
        void *p = fn(heap, flags, size);
        if (!p) break;
        if (!tt_poke_copy(&array[done], &p, sizeof(p))) {
            if (free_fn) free_fn(heap, flags & 1u, p);
            break;
        }
    }
    return done;
}

static WINAPI TT_NOSP ULONG tt_RtlMultipleFreeHeap(HANDLE heap, ULONG flags, ULONG count, void **array)
{
    if (!array || !count) return 0;
    size_t bytes = 0;
    uintptr_t base = (uintptr_t)array;
    if (!tt::checked_mul((size_t)count, sizeof(void *), &bytes) || base + bytes < base) return 0;
    PAPI(fn, "ntdll", RtlFreeHeap, WINAPI BOOLEAN (*RtlFreeHeap_t)(HANDLE, ULONG, void *));
    if (!fn) return 0;
    ULONG done = 0;
    for (ULONG i = 0; i < count; i++) {
        void *p = nullptr;
        if (!tt_peek_copy(&p, &array[i], sizeof(p))) break;
        if (fn(heap, flags, p)) done++;
    }
    return done;
}

/* (recorded, sweep310) */
static WINAPI NTSTATUS tt_RtlLockCurrentThread(void) { return (NTSTATUS)0xC00000A1; }     /* STATUS_WORKING_SET_QUOTA */
static WINAPI NTSTATUS tt_RtlUnlockCurrentThread(void) { return (NTSTATUS)0xC000002A; }   /* STATUS_NOT_LOCKED */
static bool in_a_module(void *addr)
{
    API(file_header, "ntdll", RtlPcToFileHeader, void *(WINAPI *RtlPcToFileHeader_t)(void *, void **));
    static void *s_hk;
    if (void *h = tt_ntdll_hooked(&s_hk, "RtlPcToFileHeader")) file_header = (RtlPcToFileHeader_t)h;   /* a program's hook on it */
    void *base;
    return file_header(addr, &base) != nullptr;
}
static WINAPI NTSTATUS tt_RtlLockModuleSection(void *addr) { return in_a_module(addr) ? ST_SUCCESS : ST_NOT_FOUND_P; }
static WINAPI NTSTATUS tt_RtlUnlockModuleSection(void *addr) { return in_a_module(addr) ? ST_SUCCESS : (NTSTATUS)0xC000002A; }
static WINAPI NTSTATUS tt_RtlSetProxiedProcessId(ULONG pid)
{
    if (tt_thread_has_teb()) *(volatile ULONG *)(tt_teb() + TEB_PROXIED_PID_OFF) = pid;
    else { tt::ScopedLock l(g_proc_rtl_ext_mu); g_proxied_pid = pid; }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP void tt_RtlSetThreadSubProcessTag(void *tag)
{
    if (tt_thread_has_teb_ms()) *(void *volatile *)(tt_teb() + TEB_SUBPROC_TAG_OFF) = tag;
    else g_thr_subproc_tag = tag;
}
ULONG64 tt_wob_ticket_get(void)
{
    if (tt_thread_has_teb()) {
        volatile uint32_t *p = (volatile uint32_t *)(tt_teb() + TEB_WORK_ON_BEHALF_OFF);
        uint32_t lo = p[0], hi = p[1];
        return ((ULONG64)hi << 32) | lo;
    }
    return g_thr_wob_ticket;
}
void tt_wob_ticket_set(ULONG64 v)
{
    if (tt_thread_has_teb()) {
        volatile uint32_t *p = (volatile uint32_t *)(tt_teb() + TEB_WORK_ON_BEHALF_OFF);
        p[0] = (uint32_t)(v & 0xFFFFFFFFu);
        p[1] = (uint32_t)(v >> 32);
    } else {
        g_thr_wob_ticket = v;
    }
}
static WINAPI NTSTATUS tt_RtlGetThreadWorkOnBehalfTicket(ULONG64 *ticket, ULONG *flags)
{
    NTSTATUS pst = 0;
    if (!ticket) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ticket, sizeof *ticket, &pst)) return pst;
    if (flags && !tt_probe_write_range(flags, sizeof *flags, &pst)) return pst;
    *ticket = tt_wob_ticket_get();
    if (flags) *flags = 0;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlSetThreadWorkOnBehalfTicket(const ULONG64 *ticket)
{
    NTSTATUS pst = 0;
    if (!ticket) return ST_INVALID_PARAMETER;
    ULONG64 v = 0;
    if (!tt_probe_read_val(ticket, &v, &pst)) return pst;
    tt_wob_ticket_set(v);
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlClearThreadWorkOnBehalfTicket(void)
{ tt_wob_ticket_set(0); return ST_SUCCESS; }

static WINAPI TT_NOSP NTSTATUS tt_RtlConnectToSm(const UNICODE_STRING *port_name, HANDLE port, ULONG img_type, HANDLE *out)
{
    (void)port_name; (void)port; (void)img_type;
    if (out) {
        HANDLE z = nullptr;
        if (!tt_poke_copy(out, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_NOT_SUPPORTED_P;
}
static WINAPI NTSTATUS tt_RtlSendMsgToSm(HANDLE port, void *msg) { (void)port; (void)msg; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlRegisterThreadWithCsrss(void) { return ST_SUCCESS; }

static WINAPI NTSTATUS tt_RtlConstructCrossVmEventPath(const void *guid, const void *vm_id, UNICODE_STRING *out)
{ (void)guid; (void)vm_id; (void)out; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlConstructCrossVmMutexPath(const void *guid, const void *vm_id, UNICODE_STRING *out)
{ (void)guid; (void)vm_id; (void)out; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlRaiseCustomSystemEventTrigger(const void *config)
{ return config ? ST_SUCCESS : ST_INVALID_PARAMETER; }
static WINAPI void tt_RtlLogUnexpectedCodepath(void *ctx) { (void)ctx; }
static WINAPI TT_NOSP NTSTATUS tt_RtlReportException(const void *ex_rec, const void *ctx, ULONG flags)
{
    ULONG code;
    (void)ctx; (void)flags;
    tt_guest_read(&code, ex_rec, sizeof code);   /* NULL faults (recorded); nothing is reported */
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlReportExceptionEx(const void *ex_rec, const void *ctx, ULONG flags, ULONG64 *id, void *a5)
{
    (void)ex_rec; (void)ctx; (void)flags; (void)a5;
    if (id) {
        ULONG64 z = 0;
        if (!tt_poke_copy(id, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlReportSilentProcessExit(HANDLE proc, NTSTATUS exit_status)
{ (void)exit_status; return tt_is_pseudo_handle(proc) || tt::handle(proc, 0) ? ST_SUCCESS : ST_INVALID_HANDLE; }
static WINAPI NTSTATUS tt_RtlReportSqmEscalation(ULONG id, ULONG flags, const void *data, void *a4, void *a5, void *a6)
{ (void)id; (void)flags; (void)data; (void)a4; (void)a5; (void)a6; return ST_SUCCESS; }
static WINAPI TT_NOSP NTSTATUS tt_RtlWerpReportException(ULONG pid, HANDLE mem_h, ULONG flags, HANDLE *ev, void *a5, void *a6)
{
    (void)pid; (void)mem_h; (void)flags; (void)a5; (void)a6;
    if (ev) {
        HANDLE z = nullptr;
        if (!tt_poke_copy(ev, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI LONG tt_RtlKnownExceptionFilter(void *ep) { (void)ep; return 0 /* EXCEPTION_CONTINUE_SEARCH */; }
static WINAPI void tt_RtlRaiseNoncontinuableException(const void *ex_rec, const void *ctx)
{ (void)ex_rec; (void)ctx; tt_RaiseException(0xC0000025u /* STATUS_NONCONTINUABLE_EXCEPTION */, 1, 0, nullptr); }
static WINAPI void tt_RtlRaiseExceptionForReturnAddressHijack(void)
{ tt_RaiseException(0xC0000409u, 1, 0, nullptr); }
static WINAPI void *tt_RtlGetReturnAddressHijackTarget(void) { return nullptr; }
static WINAPI TT_NOSP void tt_RtlGuardCheckLongJumpTarget(void *target, BOOLEAN check, NTSTATUS *st)
{
    (void)target; (void)check;
    if (st) {
        NTSTATUS ok = ST_SUCCESS;
        (void)tt_poke_copy(st, &ok, sizeof ok);
    }
}
static WINAPI BOOLEAN tt_RtlValidateUserCallTarget(ULONG_PTR target, ULONG_PTR flags) { (void)flags; return target != 0 ? TRUE : FALSE; }
static WINAPI void *tt_RtlGetFunctionTableListHead(void)
{
    LIST_ENTRY_FT_ *head = __atomic_load_n(&g_func_table_list, __ATOMIC_ACQUIRE);
    if (__builtin_expect(head != nullptr, 1)) return head;
    tt::ScopedLock l(g_proc_rtl_ext_mu);
    head = g_func_table_list;
    if (!head) {
        head = static_cast<LIST_ENTRY_FT_ *>(tt_heap_alloc(sizeof(LIST_ENTRY_FT_), true));
        if (head) {
            head->Flink = head;
            head->Blink = head;
            __atomic_store_n(&g_func_table_list, head, __ATOMIC_RELEASE);
        }
    }
    return head;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetImageFileMachines(const WCHAR *path, USHORT *machines)
{
    if (!path || !machines) return ST_INVALID_PARAMETER;
    size_t plen = 0;
    if (!tt_peek_len(path, &plen)) return ST_ACCESS_VIOLATION;
    USHORT m = TT_64 ? 0x8664u : 0x014Cu;
    if (!tt_poke_copy(machines, &m, sizeof m)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI void tt_RtlCaptureContext2(CONTEXT *ctx)
{
    if (ctx) tt_capture_context_self(ctx);   /* capture-here: the export walks i386 EBP, and this host frame has none */
}

static WINAPI void tt_RtlXSave(void *area, ULONG64 mask) { (void)area; (void)mask; }
static WINAPI void tt_RtlXRestore(const void *area, ULONG64 mask) { (void)area; (void)mask; }

static WINAPI TT_NOSP NTSTATUS tt_RtlCreateUserFiberShadowStack(SIZE_T size, void **out)
{
    (void)size;
    if (out) {
        void *z = nullptr;
        if (!tt_poke_copy(out, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_NOT_SUPPORTED_P;
}
static WINAPI NTSTATUS tt_RtlFreeUserFiberShadowStack(void *stack)
{ (void)stack; return ST_SUCCESS; }
static WINAPI void tt_RtlUserFiberStart(void) {}

static WINAPI NTSTATUS tt_RtlCallEnclave(void *routine, void *param, ULONG flags, void **ret_val)
{
    PAPI(fn, "ntdll", NtCallEnclave, WINAPI NTSTATUS (*NtCallEnclave_t)(void *, void *, BOOLEAN, void **));
    return fn ? fn(routine, param, (BOOLEAN)(flags != 0), ret_val) : ST_NOT_SUPPORTED_P;
}
static WINAPI void tt_RtlCallEnclaveReturn(void) {}
static WINAPI void tt_RtlEnclaveCallDispatch(void) {}
static WINAPI void tt_RtlEnclaveCallDispatchReturn(void) {}
static WINAPI BOOLEAN tt_RtlIsEnclaveFeaturePresent(ULONG feat) { (void)feat; return FALSE; }

static WINAPI NTSTATUS tt_RtlWow64CallFunction64(ULONG64 fn, ULONG flags, ULONG ctx_len, ULONG64 *a1, ULONG64 *a2, ULONG64 *a3)
{ (void)fn; (void)flags; (void)ctx_len; (void)a1; (void)a2; (void)a3; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlWow64ChangeProcessState(HANDLE st_h, HANDLE proc, ULONG type, void *ext, SIZE_T ext_len, ULONG flags)
{
    PAPI(fn, "ntdll", NtChangeProcessState, WINAPI NTSTATUS (*NtChangeProcessState_t)(HANDLE, HANDLE, ULONG, void *, SIZE_T, ULONG));
    return fn ? fn(st_h, proc, type, ext, ext_len, flags) : ST_NOT_SUPPORTED_P;
}
static WINAPI NTSTATUS tt_RtlWow64ChangeThreadState(HANDLE st_h, HANDLE thr, ULONG type, void *ext, SIZE_T ext_len, ULONG flags)
{
    PAPI(fn, "ntdll", NtChangeThreadState, WINAPI NTSTATUS (*NtChangeThreadState_t)(HANDLE, HANDLE, ULONG, void *, SIZE_T, ULONG));
    return fn ? fn(st_h, thr, type, ext, ext_len, flags) : ST_NOT_SUPPORTED_P;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlWow64GetCpuAreaEnabledFeatures(const void *area, ULONG64 *feats)
{
    (void)area;
    if (feats) {
        ULONG64 z = 0;
        if (!tt_poke_copy(feats, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI USHORT tt_RtlWow64GetEquivalentMachineCHPE(USHORT machine) { return machine; }
static WINAPI NTSTATUS tt_RtlWow64LogMessageInEventLogger(ULONG id, const UNICODE_STRING *msg, NTSTATUS st)
{ (void)id; (void)msg; (void)st; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlWow64SuspendProcess(HANDLE proc)
{
    PAPI(fn, "ntdll", NtSuspendProcess, WINAPI NTSTATUS (*NtSuspendProcess_t)(HANDLE));
    return fn ? fn(proc) : ST_NOT_SUPPORTED_P;
}
static WINAPI NTSTATUS tt_RtlpWow64CtxFromAmd64(ULONG flags, const void *amd64_ctx, void *wow_ctx)
{ (void)flags; (void)amd64_ctx; (void)wow_ctx; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlpWow64GetContextOnAmd64(const void *amd64_ctx, void *wow_ctx)
{ (void)amd64_ctx; (void)wow_ctx; return ST_NOT_SUPPORTED_P; }
static WINAPI NTSTATUS tt_RtlpWow64SetContextOnAmd64(void *amd64_ctx, const void *wow_ctx)
{ (void)amd64_ctx; (void)wow_ctx; return ST_NOT_SUPPORTED_P; }

static WINAPI void tt_ExpInterlockedPopEntrySListEnd(void) {}
static WINAPI void tt_ExpInterlockedPopEntrySListFault(void) {}
static WINAPI void tt_ExpInterlockedPopEntrySListResume(void) {}
static CDECL void tt___misaligned_access(void) {}

TT_NT_BRIDGE(RtlQueryModuleInformation)

TT_EXPORTS("ntdll", ntdll_proc_rtl,
    TT_X(RtlSetProcessIsCritical), TT_X(RtlSetThreadIsCritical), TT_X(RtlSetThreadPoolStartFunc),
    TT_X(RtlCheckProcessParameters), TT_X(RtlInitializeContext), TT_X(RtlRemoteCall), TT_X(RtlQueueApcWow64Thread),
    TT_X(RtlEnumProcessHeaps), TT_X(RtlValidateProcessHeaps), TT_X(RtlExtendHeap), TT_X(RtlProtectHeap),
    TT_X(RtlZeroHeap), TT_X(RtlUsageHeap), TT_X(RtlCreateTagHeap), TT_X(RtlQueryTagHeap),
    TT_X(RtlQueryProcessLockInformation), TT_X(RtlCheckForOrphanedCriticalSections),
    TT_X(RtlEnableEarlyCriticalSectionEventCreation), TT_X(RtlpNotOwnerCriticalSection),
    TT_X(RtlCancelTimer), TT_X(RtlSetTimer), TT_X(RtlDeleteTimerQueue),
    TT_X(RtlRegisterSecureMemoryCacheCallback), TT_X(RtlFlushSecureMemoryCache),
#ifdef __x86_64__
    /* Data exports (2) */
    { "RtlNtdllName", (void *)&g_RtlNtdllName },
    { "RtlpScpCfgNtdllExports", (void *)g_RtlpScpCfgNtdllExports },
#endif
    /* KAFFINITY_EX (19) */
    TT_X(RtlSizeOfAffinityEx), TT_X(RtlInitializeAffinityEx), TT_X(RtlAddGroupAffinityEx),
    TT_X(RtlRemoveGroupAffinityEx), TT_X(RtlUpdateGroupAffinityEx), TT_X(RtlQueryGroupAffinityEx),
    TT_X(RtlFirstGroupAffinityEx), TT_X(RtlCopyAffinityEx), TT_X(RtlAndAffinityEx),
    TT_X(RtlOrAffinityEx), TT_X(RtlXorAffinityEx), TT_X(RtlSubtractAffinityEx),
    TT_X(RtlComplementAffinityEx), TT_X(RtlCountSetBitsAffinityEx), TT_X(RtlIsEmptyAffinityEx),
    TT_X(RtlIsEqualAffinityEx), TT_X(RtlIsSubsetAffinityEx), TT_X(RtlIsSingleGroupAffinityEx),
    TT_X(RtlIsMultipleProcessorAffinityEx),
    /* Sync / SRW / CS / RCU / FLS / TLS (21) */
    TT_X(RtlAcquireReleaseSRWLockExclusive), TT_X(RtlConvertSRWLockExclusiveToShared),
    TT_X(RtlTryConvertSRWLockSharedToExclusiveOrRelease), TT_X(RtlUpdateClonedSRWLock),
    TT_X(RtlWakeAddressAllNoFence), TT_X(RtlWakeAddressSingleNoFence), TT_X(RtlBarrierForDelete),
    TT_X(RtlTryAcquirePebLock), TT_X(RtlQueryCriticalSectionOwner),
    TT_X(RtlGetCriticalSectionRecursionCount), TT_X(RtlUpdateClonedCriticalSection),
    TT_X(RtlRcuAllocate), TT_X(RtlRcuFree), TT_X(RtlRcuReadLock), TT_X(RtlRcuReadUnlock), TT_X(RtlRcuSynchronize),
    TT_X(RtlFlsAllocEx), TT_X(RtlTlsAlloc), TT_X(RtlTlsFree), TT_X(RtlTlsSetValue),
    /* WNF (11) */
    TT_X(RtlAllocateWnfSerializationGroup), TT_X(RtlEqualWnfChangeStamps),
    TT_X(RtlPublishWnfStateData), TT_X(RtlTestAndPublishWnfStateData),
    TT_X(RtlQueryWnfStateDataWithExplicitScope), TT_X(RtlQueryWnfStateData),
    TT_X(RtlQueryWnfMetaNotification), TT_X(RtlRegisterForWnfMetaNotification),
    TT_X(RtlWaitForWnfMetaNotification), TT_X(RtlUnsubscribeWnfNotificationWithCompletionCallback),
    TT_X(RtlWnfDllUnloadCallback),
    /* Feature Configuration (18) */
    TT_X(RtlQueryFeatureConfiguration), TT_X(RtlQueryAllFeatureConfigurations),
    TT_X(RtlQueryFeatureConfigurationChangeStamp), TT_X(RtlSetFeatureConfigurations),
    TT_X(RtlOverwriteFeatureConfigurationBuffer), TT_X(RtlRegisterFeatureConfigurationChangeNotification),
    TT_X(RtlUnregisterFeatureConfigurationChangeNotification), TT_X(RtlNotifyFeatureUsage),
    TT_X(RtlSubscribeForFeatureUsageNotification), TT_X(RtlUnsubscribeFromFeatureUsageNotifications),
    TT_X(RtlQueryFeatureUsageNotificationSubscriptions), TT_X(RtlQueryInternalFeatureConfiguration),
    TT_X(RtlQueryAllInternalFeatureConfigurations), TT_X(RtlQueryAllInternalRuntimeFeatureConfigurations),
    TT_X(RtlGetFeatureToggleConfiguration), TT_X(RtlGetFeatureTogglesChangeToken),
    TT_X(RtlNotifyFeatureToggleUsage), TT_X(RtlIsFeatureEnabledForEnterprise),
    /* UMS (13) */
    TT_X(RtlCreateUmsCompletionList), TT_X(RtlDeleteUmsCompletionList),
    TT_X(RtlDequeueUmsCompletionListItems), TT_X(RtlGetUmsCompletionListEvent),
    TT_X(RtlCreateUmsThreadContext), TT_X(RtlDeleteUmsThreadContext),
    TT_X(RtlEnterUmsSchedulingMode), TT_X(RtlExecuteUmsThread), TT_X(RtlGetCurrentUmsThread),
    TT_X(RtlGetNextUmsListItem), TT_X(RtlQueryUmsThreadInformation),
    TT_X(RtlSetUmsThreadInformation), TT_X(RtlUmsThreadYield),
    /* BootStatus / Placeholder / AvailableCpus / System (44) */
    TT_X(RtlCheckBootStatusIntegrity), TT_X(RtlCheckSystemBootStatusIntegrity),
    TT_X(RtlGetSystemBootStatus), TT_X(RtlGetSystemBootStatusEx),
    TT_X(RtlSetSystemBootStatus), TT_X(RtlSetSystemBootStatusEx),
    TT_X(RtlRestoreBootStatusDefaults), TT_X(RtlRestoreSystemBootStatusDefaults),
    TT_X(RtlCheckPortableOperatingSystem), TT_X(RtlSetPortableOperatingSystem),
    TT_X(RtlIsCloudFilesPlaceholder), TT_X(RtlIsPartialPlaceholder),
    TT_X(RtlIsPartialPlaceholderFileHandle), TT_X(RtlIsPartialPlaceholderFileInfo),
    TT_X(RtlQueryThreadPlaceholderCompatibilityMode), TT_X(RtlSetThreadPlaceholderCompatibilityMode),
    TT_X(RtlSetProcessPlaceholderCompatibilityMode),
    TT_X(RtlQueryProcessAvailableCpusCount), TT_X(RtlQueryProcessAvailableCpus),
    TT_X(RtlRegisterAvailableCpusChangeNotification), TT_X(RtlUnregisterAvailableCpusChangeNotification),
    TT_X(RtlGetActiveConsoleId), TT_X(RtlGetConsoleSessionForegroundProcessId),
    TT_X(RtlGetCurrentProcessorNumber), TT_X(RtlGetCurrentServiceSessionId),
    TT_X(RtlGetCurrentThreadPrimaryGroup), TT_X(RtlGetSessionProperties), TT_X(RtlGetSuiteMask),
    TT_X(RtlGetSystemGlobalData), TT_X(RtlIsApiSetImplemented), TT_X(RtlIsCurrentThreadAttachExempt),
    TT_X(RtlIsMultiSessionSku), TT_X(RtlIsMultiUsersInSessionSku),
    TT_X(RtlIsNonEmptyDirectoryReparsePointAllowed), TT_X(RtlIsStateSeparationEnabled),
    TT_X(RtlOsDeploymentState), TT_X(RtlGetPersistedStateLocation),
    TT_X(RtlQueryImageMitigationPolicy), TT_X(RtlSetImageMitigationPolicy),
    TT_XNT(RtlQueryModuleInformation), TT_X(RtlQueryRegistryValueWithFallback),
    TT_X(RtlQueryResourcePolicy), TT_X(RtlQueryValidationRunlevel), TT_X(RtlSwitchedVVI),
    /* Process / Env / Heap / Debug / Context / Enclave / Wow64 / Fiber / Misc (78) */
    TT_X(RtlDeregisterSecureMemoryCacheCallback), TT_X(RtlDelayExecution),
    TT_X(RtlAllocateActivationContextStack), TT_X(RtlPrepareForProcessCloning),
    TT_X(RtlCompleteProcessCloning), TT_X(RtlCloneUserProcess), TT_X(RtlCreateProcessReflection),
    TT_X(RtlCreateUserProcessEx), TT_X(RtlCreateProcessParametersWithTemplate),
    TT_X(RtlCreateEnvironmentEx), TT_X(RtlSetEnvironmentStrings), TT_X(RtlSetEnvironmentVar),
    TT_X(RtlEncodeRemotePointer), TT_X(RtlDecodeRemotePointer),
    TT_X(RtlCommitDebugInfo), TT_X(RtlDeCommitDebugInfo), TT_X(RtlSetProcessDebugInformation),
    TT_X(RtlpQueryProcessDebugInformationRemote), TT_X(RtlpQueryProcessDebugInformationFromWow64),
    TT_X(RtlDetectHeapLeaks), TT_X(RtlFlushHeaps), TT_X(RtlHeapTrkInitialize),
    TT_X(RtlMultipleAllocateHeap), TT_X(RtlMultipleFreeHeap),
    TT_X(RtlLockCurrentThread), TT_X(RtlUnlockCurrentThread),
    TT_X(RtlLockModuleSection), TT_X(RtlUnlockModuleSection),
    TT_X(RtlSetProxiedProcessId), TT_X(RtlSetThreadSubProcessTag),
    TT_X(RtlGetThreadWorkOnBehalfTicket), TT_X(RtlSetThreadWorkOnBehalfTicket),
    TT_X(RtlClearThreadWorkOnBehalfTicket), TT_X(RtlConnectToSm), TT_X(RtlSendMsgToSm),
    TT_X(RtlRegisterThreadWithCsrss), TT_X(RtlConstructCrossVmEventPath),
    TT_X(RtlConstructCrossVmMutexPath), TT_X(RtlRaiseCustomSystemEventTrigger),
    TT_X(RtlLogUnexpectedCodepath), TT_X(RtlReportException), TT_X(RtlReportExceptionEx),
    TT_X(RtlReportSilentProcessExit), TT_X(RtlReportSqmEscalation), TT_X(RtlWerpReportException),
    TT_X(RtlKnownExceptionFilter), TT_X(RtlRaiseNoncontinuableException),
    TT_X(RtlRaiseExceptionForReturnAddressHijack), TT_X(RtlGetReturnAddressHijackTarget),
    TT_X(RtlGuardCheckLongJumpTarget), TT_X(RtlValidateUserCallTarget),
    TT_X(RtlGetFunctionTableListHead), TT_X(RtlGetImageFileMachines),
    TT_X(RtlCaptureContext2), TT_X(RtlXSave), TT_X(RtlXRestore),
    TT_X(RtlCreateUserFiberShadowStack), TT_X(RtlFreeUserFiberShadowStack), TT_X(RtlUserFiberStart),
    TT_X(RtlCallEnclave), TT_X(RtlCallEnclaveReturn), TT_X(RtlEnclaveCallDispatch),
    TT_X(RtlEnclaveCallDispatchReturn), TT_X(RtlIsEnclaveFeaturePresent),
    TT_X(RtlWow64CallFunction64), TT_X(RtlWow64ChangeProcessState), TT_X(RtlWow64ChangeThreadState),
    TT_X(RtlWow64GetCpuAreaEnabledFeatures), TT_X(RtlWow64GetEquivalentMachineCHPE),
    TT_X(RtlWow64LogMessageInEventLogger), TT_X(RtlWow64SuspendProcess),
    TT_X(RtlpWow64CtxFromAmd64), TT_X(RtlpWow64GetContextOnAmd64), TT_X(RtlpWow64SetContextOnAmd64),
    TT_X(ExpInterlockedPopEntrySListEnd), TT_X(ExpInterlockedPopEntrySListFault),
    TT_X(ExpInterlockedPopEntrySListResume), TT_X(__misaligned_access))

static CDECL TT_NOSP int *ntdll_errno(void)
{
    return (int *)&((void **)(tt_teb() + TEB_TlsSlots))[16];
}
TT_EXPORTS("ntdll", ntdll_proc_rtl_errno, { "_errno", (void *)ntdll_errno })

#ifndef __x86_64__
static tt_export ntdll_proc_rtl_data_exp[2];
static tt_export_table ntdll_proc_rtl_data_tab = { "ntdll", ntdll_proc_rtl_data_exp, 2, NULL };
__attribute__((constructor)) static void ntdll_proc_rtl_data_init(void)
{
    auto *d = static_cast<NtdllProcRtlLowData *>(
        tt_low_data_alloc(sizeof(NtdllProcRtlLowData), alignof(NtdllProcRtlLowData)));
    if (!d) return;
    memset(d, 0, sizeof(*d));
    static const WCHAR nm[10] = { 'n','t','d','l','l','.','d','l','l',0 };
    memcpy(d->ntdll_name_buf, nm, sizeof(nm));
    d->ntdll_name.Length = 18;
    d->ntdll_name.MaximumLength = 20;
    d->ntdll_name.Buffer = d->ntdll_name_buf;
    ntdll_proc_rtl_data_exp[0] = { "RtlNtdllName",           (void *)&d->ntdll_name };
    ntdll_proc_rtl_data_exp[1] = { "RtlpScpCfgNtdllExports", (void *)d->scp_cfg_exports };
    tt_register_exports(&ntdll_proc_rtl_data_tab);
}
#endif
