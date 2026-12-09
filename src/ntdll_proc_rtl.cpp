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
#include <algorithm>
#include <deque>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

extern bool tt_privilege_enabled(DWORD luid);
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

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_UNSUCCESSFUL = (NTSTATUS)0xC0000001,
    ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_HANDLE = (NTSTATUS)0xC0000008,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017,
    ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024,
    ST_PRIVILEGE_NOT_HELD = (NTSTATUS)0xC0000061, ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB;

#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

/* Exact Windows RTL_DEBUG_INFORMATION layout (matches src/ntdll.cpp) */
struct RTL_DEBUG_INFO_ {
    HANDLE    SectionHandleClient;
    void     *ViewBaseClient;
    void     *ViewBaseTarget;
    ULONG_PTR ViewBaseDelta;
    HANDLE    EventPairClient;
    HANDLE    EventPairTarget;
    HANDLE    TargetProcessId;
    HANDLE    TargetThreadHandle;
    ULONG     Flags;
    SIZE_T    OffsetFree;
    SIZE_T    CommitSize;
    SIZE_T    ViewSize;
    void     *Modules;
    void     *BackTraces;
    void     *Heaps;
    void     *Locks;
    void     *SpecificHeap;
    HANDLE    TargetProcessHandle;
    void     *VerifierOptions;
    void     *ProcessHeap;
    HANDLE    CriticalSectionHandle;
    HANDLE    CriticalSectionOwnerThread;
    void     *Reserved[4];
};
static_assert(offsetof(RTL_DEBUG_INFO_, Locks) == (TT_64 ? 0x78 : 0x3C), "RTL_DEBUG_INFORMATION.Locks");
static_assert(sizeof(RTL_DEBUG_INFO_) == (TT_64 ? 0xD0 : 0x68), "RTL_DEBUG_INFORMATION size");

void *dbg_buf_alloc(RTL_DEBUG_INFO_ *buf, SIZE_T bytes, NTSTATUS *err_out)
{
    if (buf->OffsetFree < sizeof(RTL_DEBUG_INFO_)) {
        if (err_out) *err_out = ST_INVALID_PARAMETER;
        return nullptr;
    }
    SIZE_T off = (buf->OffsetFree + 7u) & ~(SIZE_T)7u;
    if (off < buf->OffsetFree || bytes > buf->ViewSize || off > buf->ViewSize - bytes) {
        if (err_out) *err_out = ST_NO_MEMORY;
        return nullptr;
    }
    void *p = (uint8_t *)buf + off;
    NTSTATUS pst = 0;
    if (bytes && !tt_probe_write_range(p, bytes, &pst)) {
        if (err_out) *err_out = pst;
        return nullptr;
    }
    memset(p, 0, bytes);
    buf->OffsetFree = off + bytes;
    return p;
}

NTSTATUS validate_process_handle(HANDLE h, bool *is_self)
{
    *is_self = false;
    if (h == (HANDLE)(LONG_PTR)-1) {
        *is_self = true;
        return ST_SUCCESS;
    }
    LONG_PTR v = (LONG_PTR)h;
    if (v == -2 || v == -4 || v == -5 || v == -6) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref r = tt::handle(h, 0);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_PROCESS) return ST_OBJECT_TYPE_MISMATCH;
    *is_self = (r->u.process.pid == getpid());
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

static __thread bool g_thread_is_critical = false;
static pthread_mutex_t g_tp_start_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_tp_start_func = nullptr;
static void *g_tp_exit_func = nullptr;

static WINAPI NTSTATUS tt_RtlSetProcessIsCritical(BOOLEAN new_val, BOOLEAN *old_val, BOOLEAN check_flag)
{
    NTSTATUS pst = 0;
    if (old_val && !tt_probe_write_range(old_val, sizeof(BOOLEAN), &pst)) return pst;
    if (check_flag) {
        ULONG gflags = tt_peb ? *(const ULONG *)(tt_peb + PEB_NtGlobalFlag) : 0;
        if (!(gflags & 0x00100000u /* FLG_ENABLE_SYSTEM_CRIT_BREAKS */)) {
            if (old_val) *old_val = FALSE;
            return ST_UNSUCCESSFUL;
        }
    }
    API(qproc, "ntdll", NtQueryInformationProcess,
        NTSTATUS (WINAPI *NtQueryInformationProcess_t)(HANDLE, ULONG, void *, ULONG, ULONG *));
    API(sproc, "ntdll", NtSetInformationProcess,
        NTSTATUS (WINAPI *NtSetInformationProcess_t)(HANDLE, ULONG, void *, ULONG));
    if (!sproc) return ST_NOT_SUPPORTED;

    if (old_val) {
        ULONG cur = 0;
        if (qproc && qproc((HANDLE)(LONG_PTR)-1, 29 /* ProcessBreakOnTermination */, &cur, sizeof(cur), nullptr) == ST_SUCCESS)
            *old_val = cur ? TRUE : FALSE;
        else
            *old_val = FALSE;
    }
    ULONG v = new_val ? 1u : 0u;
    return sproc((HANDLE)(LONG_PTR)-1, 29 /* ProcessBreakOnTermination */, &v, sizeof(v));
}

static WINAPI NTSTATUS tt_RtlSetThreadIsCritical(BOOLEAN new_val, BOOLEAN *old_val, BOOLEAN need_breaks)
{
    NTSTATUS pst = 0;
    if (old_val && !tt_probe_write_range(old_val, sizeof(BOOLEAN), &pst)) return pst;
    if (need_breaks) {
        ULONG gflags = tt_peb ? *(const ULONG *)(tt_peb + PEB_NtGlobalFlag) : 0;
        if (!(gflags & 0x00100000u /* FLG_ENABLE_SYSTEM_CRIT_BREAKS */)) {
            if (old_val) *old_val = FALSE;
            return ST_UNSUCCESSFUL;
        }
    }
    if (old_val) *old_val = g_thread_is_critical ? TRUE : FALSE;
    if (!tt_privilege_enabled(20 /* SeDebugPrivilege */)) return ST_PRIVILEGE_NOT_HELD;

    API(sthr, "ntdll", NtSetInformationThread,
        NTSTATUS (WINAPI *NtSetInformationThread_t)(HANDLE, ULONG, void *, ULONG));
    ULONG v = new_val ? 1u : 0u;
    NTSTATUS st = sthr ? sthr((HANDLE)(LONG_PTR)-2, 18 /* ThreadBreakOnTermination */, &v, sizeof(v)) : ST_SUCCESS;
    if (!st) g_thread_is_critical = (new_val != 0);
    return st;
}

static WINAPI NTSTATUS tt_RtlSetThreadPoolStartFunc(void *start_func, void *exit_func)
{
    tt::ScopedLock l(g_tp_start_lock);
    g_tp_start_func = start_func;
    g_tp_exit_func = exit_func;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCheckProcessParameters(void *params, const WCHAR *str, ULONG *out_val, ULONG flags)
{
    (void)str;
    (void)flags;
    NTSTATUS pst = 0;
    if (!params) return ST_INVALID_PARAMETER;
    if (out_val && !tt_probe_write_range(out_val, sizeof(ULONG), &pst)) return pst;
    ULONG hdr[4] = {};
    if (!tt_probe_read_range(params, sizeof(hdr), &pst)) return pst;
    memcpy(hdr, params, sizeof(hdr));
    ULONG max_len = hdr[0], cur_len = hdr[1];
    if (max_len < sizeof(hdr) || cur_len > max_len) return ST_INVALID_PARAMETER;
    if (out_val) *out_val = hdr[2]; /* RTL_USER_PROCESS_PARAMETERS.Flags */
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlInitializeContext(HANDLE process, CONTEXT *ctx, void *param, void *initial_pc, void *initial_sp)
{
    NTSTATUS pst = 0;
    if (!ctx) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ctx, sizeof(CONTEXT), &pst)) return pst;
    bool self = false;
    if (NTSTATUS st = validate_process_handle(process, &self)) return st;

    memset(ctx, 0, sizeof(*ctx));
#if TT_64
    ctx->ContextFlags = CONTEXT_FULL;
    ctx->SegCs = 0x33;
    ctx->SegDs = 0x2B;
    ctx->SegEs = 0x2B;
    ctx->SegFs = 0x53;
    ctx->SegGs = 0x2B;
    ctx->SegSs = 0x2B;
    ctx->EFlags = 0x200; /* IF */
    ctx->MxCsr = 0x1F80;
    ctx->FltSave.ControlWord = 0x027F;
    ctx->FltSave.MxCsr = 0x1F80;
    ctx->Rip = (DWORD64)(uintptr_t)initial_pc;
    ctx->Rcx = (DWORD64)(uintptr_t)param;
    if (initial_sp) {
        uintptr_t sp = ((uintptr_t)initial_sp & ~(uintptr_t)0xFu) - 8u;
        ctx->Rsp = (DWORD64)sp;
    }
#else
    ctx->ContextFlags = CONTEXT_FULL;
    ctx->SegCs = 0x23;
    ctx->SegDs = 0x2B;
    ctx->SegEs = 0x2B;
    ctx->SegFs = 0x53;
    ctx->SegGs = 0x2B;
    ctx->SegSs = 0x2B;
    ctx->EFlags = 0x200; /* IF */
    ctx->FloatSave.ControlWord = 0x027F;
    ctx->Eip = (DWORD)(uintptr_t)initial_pc;
    ctx->Eax = (DWORD)(uintptr_t)initial_pc;
    ctx->Ebx = (DWORD)(uintptr_t)param;
    if (initial_sp) {
        uintptr_t sp = (uintptr_t)initial_sp & ~(uintptr_t)3u;
        if (self && sp >= 8u && tt_probe_write_range((void *)(sp - 8u), 8u, &pst)) {
            DWORD frame[2] = { 0u, (DWORD)(uintptr_t)param };
            memcpy((void *)(sp - 8u), frame, sizeof(frame));
            sp -= 8u;
        }
        ctx->Esp = (DWORD)sp;
    }
#endif
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlRemoteCall(HANDLE process, HANDLE thread, void *call_site,
                                        ULONG arg_count, ULONG_PTR *args, BOOLEAN pass_context, BOOLEAN already_suspended)
{
    NTSTATUS pst = 0;
    bool self_proc = false;
    if (NTSTATUS st = validate_process_handle(process, &self_proc)) return st;
    tt::Ref tref;
    bool self_thr = false;
    if (NTSTATUS st = validate_thread_handle(thread, &tref, &self_thr)) return st;
    if (!self_proc) return ST_ACCESS_DENIED;
    if (self_thr || !call_site || arg_count > 16) return ST_INVALID_PARAMETER;
    ULONG_PTR local_args[16] = {};
    if (arg_count > 0) {
        if (!args || !tt_probe_read_range(args, (size_t)arg_count * sizeof(ULONG_PTR), &pst))
            return args ? pst : ST_INVALID_PARAMETER;
        memcpy(local_args, args, (size_t)arg_count * sizeof(ULONG_PTR));
    }

    API(susp, "ntdll", NtSuspendThread, NTSTATUS (WINAPI *NtSuspendThread_t)(HANDLE, ULONG *));
    API(res,  "ntdll", NtResumeThread,  NTSTATUS (WINAPI *NtResumeThread_t)(HANDLE, ULONG *));
    API(gctx, "ntdll", NtGetContextThread, NTSTATUS (WINAPI *NtGetContextThread_t)(HANDLE, CONTEXT *));
    API(sctx, "ntdll", NtSetContextThread, NTSTATUS (WINAPI *NtSetContextThread_t)(HANDLE, const CONTEXT *));
    if (!gctx || !sctx || !susp || !res) return ST_NOT_SUPPORTED;

    bool did_suspend = false;
    if (!already_suspended) {
        NTSTATUS st = susp(thread, nullptr);
        if (st) return st;
        did_suspend = true;
    }

    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_FULL;
    NTSTATUS st = gctx(thread, &ctx);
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
            if (pass_context) memcpy((void *)saved_ctx_addr, &ctx, sizeof(CONTEXT));
            ULONG_PTR *slots = (ULONG_PTR *)sp;
            slots[0] = orig_rip;
            ULONG_PTR eff_args[17] = {};
            size_t idx = 0;
            if (pass_context) eff_args[idx++] = saved_ctx_addr;
            for (ULONG i = 0; i < arg_count; i++) eff_args[idx++] = local_args[i];
            if (idx > 0) ctx.Rcx = eff_args[0];
            if (idx > 1) ctx.Rdx = eff_args[1];
            if (idx > 2) ctx.R8  = eff_args[2];
            if (idx > 3) ctx.R9  = eff_args[3];
            for (size_t i = 4; i < idx; i++) slots[1 + i] = eff_args[i];
            ctx.Rsp = (DWORD64)sp;
            ctx.Rip = (DWORD64)(uintptr_t)call_site;
            st = sctx(thread, &ctx);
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
            if (pass_context) memcpy((void *)saved_ctx_addr, &ctx, sizeof(CONTEXT));
            DWORD *slots = (DWORD *)sp;
            slots[0] = (DWORD)orig_eip;
            size_t pos = 1;
            if (pass_context) slots[pos++] = (DWORD)saved_ctx_addr;
            for (ULONG i = 0; i < arg_count; i++) slots[pos++] = (DWORD)local_args[i];
            ctx.Esp = (DWORD)sp;
            ctx.Eip = (DWORD)(uintptr_t)call_site;
            st = sctx(thread, &ctx);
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

struct HeapTagRecord {
    WCHAR name[25]; /* Windows MAX_PATH_TAG_NAME = 24 chars + NUL */
    ULONG allocs;
    ULONG frees;
    SIZE_T bytes;
};

struct HeapTagTable {
    std::deque<HeapTagRecord> tags; /* pointer-stable on push_back; 0-indexed => tag_index = idx + 1 */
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
    std::vector<HANDLE> hs = snapshot_process_heaps();
    for (HANDLE h : hs) {
        NTSTATUS st;
        {
            tt::AppCall app;
            st = enum_routine(h, param);
        }
        if (st != ST_SUCCESS) return st;
    }
    return ST_SUCCESS;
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
    tt::ScopedLock l(g_heap_extra_lock);
    g_heap_protected[heap] = (make_readonly != 0);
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
    std::u16string prefix;
    if (tag_prefix) {
        size_t plen = 0;
        if (!tt_safe_wcsnlen(tag_prefix, 256, &plen)) return 0;
        prefix.assign((const char16_t *)tag_prefix, plen);
    }
    std::vector<std::u16string> names;
    if (tag_names) {
        const WCHAR *p = tag_names;
        uint16_t first = 0;
        if (!tt_peek_u16(p, &first)) return 0;
        if (first == '!') {
            /* "!Prefix" resets or sets default prefix; skip '!' */
            size_t len = 0;
            if (!tt_safe_wcsnlen(p + 1, 256, &len)) return 0;
            prefix.assign((const char16_t *)(p + 1), len);
            p += 1 + len + 1;
        }
        /* Multi-sz list of tag names terminated by double NUL */
        for (size_t count = 0; count < 256; count++) {
            uint16_t ch = 0;
            if (!tt_peek_u16(p, &ch) || ch == 0) break;
            size_t len = 0;
            if (!tt_safe_wcsnlen(p, 256, &len)) break;
            std::u16string full = prefix.empty() ? std::u16string((const char16_t *)p, len)
                                                 : (prefix + std::u16string((const char16_t *)p, len));
            names.push_back(std::move(full));
            p += len + 1;
        }
    }
    if (names.empty()) {
        names.push_back(prefix.empty() ? u"Tag" : prefix);
    }

    tt::ScopedLock l(g_heap_extra_lock);
    HeapTagTable &tbl = g_heap_tags[heap];
    if (tbl.tags.size() + names.size() > 0x0FFFu) return 0;
    ULONG first_index = (ULONG)(tbl.tags.size() + 1);
    for (const auto &nm : names) {
        HeapTagRecord rec = {};
        size_t copy_n = nm.size() > 24 ? 24 : nm.size();
        if (copy_n) memcpy(rec.name, nm.data(), copy_n * sizeof(WCHAR));
        rec.name[copy_n] = 0;
        tbl.tags.push_back(rec);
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

    tt::ScopedLock l(g_heap_extra_lock);
    auto it = g_heap_tags.find(heap);
    if (it == g_heap_tags.end()) return nullptr;
    if (tag_index > it->second.tags.size()) return nullptr;
    HeapTagRecord &rec = it->second.tags[tag_index - 1];
    if (tag_info) {
        tag_info->NumberOfAllocations = rec.allocs;
        tag_info->NumberOfFrees = rec.frees;
        tag_info->BytesAllocated = rec.bytes;
    }
    if (reset_counters) {
        rec.allocs = 0;
        rec.frees = 0;
        rec.bytes = 0;
    }
    return rec.name;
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
    RTL_PROCESS_LOCKS_ *locks = (RTL_PROCESS_LOCKS_ *)dbg_buf_alloc(buf, offsetof(RTL_PROCESS_LOCKS_, Locks), &alloc_err);
    if (!locks) return alloc_err;
    locks->NumberOfLocks = 0;
    buf->Locks = locks;
    return ST_SUCCESS;
}

static WINAPI void tt_RtlCheckForOrphanedCriticalSections(HANDLE thread)
{
    (void)thread;
}

static WINAPI void tt_RtlEnableEarlyCriticalSectionEventCreation(void)
{
    __atomic_store_n(&g_early_cs_event_creation, true, __ATOMIC_RELEASE);
}

static WINAPI void tt_RtlpNotOwnerCriticalSection(void *cs)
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
    if (!callback) return ST_INVALID_PARAMETER;
    tt::ScopedLock l(g_sec_mem_lock);
    for (SecureMemCbEntry &existing : g_sec_mem_cbs) {
        if (existing.cb == callback) {
            existing.returns_boolean = returns_boolean;
            return ST_SUCCESS;
        }
    }
    g_sec_mem_cbs.push_back({ callback, returns_boolean });
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlRegisterSecureMemoryCacheCallback(SECURE_MEM_CB callback)
{
    return tt_secure_mem_cache_register((void *)callback, false);
}

bool tt_secure_mem_cache_deregister(void *callback)
{
    if (!callback) return false;
    tt::ScopedLock l(g_sec_mem_lock);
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
    std::vector<SecureMemCbEntry> snap;
    {
        tt::ScopedLock l(g_sec_mem_lock);
        snap = g_sec_mem_cbs;
    }
    if (snap.empty()) return FALSE;
    bool any_flushed = false;
    for (const SecureMemCbEntry &entry : snap) {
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
    return any_flushed ? TRUE : FALSE;
}

TT_EXPORTS("ntdll", ntdll_proc_rtl,
    TT_X(RtlSetProcessIsCritical), TT_X(RtlSetThreadIsCritical), TT_X(RtlSetThreadPoolStartFunc),
    TT_X(RtlCheckProcessParameters), TT_X(RtlInitializeContext), TT_X(RtlRemoteCall), TT_X(RtlQueueApcWow64Thread),
    TT_X(RtlEnumProcessHeaps), TT_X(RtlValidateProcessHeaps), TT_X(RtlExtendHeap), TT_X(RtlProtectHeap),
    TT_X(RtlZeroHeap), TT_X(RtlUsageHeap), TT_X(RtlCreateTagHeap), TT_X(RtlQueryTagHeap),
    TT_X(RtlQueryProcessLockInformation), TT_X(RtlCheckForOrphanedCriticalSections),
    TT_X(RtlEnableEarlyCriticalSectionEventCreation), TT_X(RtlpNotOwnerCriticalSection),
    TT_X(RtlCancelTimer), TT_X(RtlSetTimer), TT_X(RtlDeleteTimerQueue),
    TT_X(RtlRegisterSecureMemoryCacheCallback), TT_X(RtlFlushSecureMemoryCache))
