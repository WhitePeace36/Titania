/*
 * ntdll debug, exception-filter, verifier, stack-trace DB, and trace-database exports
 * (tests/ntdll_wave2_529.c):
 *
 *   debug/eh   DbgQueryDebugFilterState, DbgSetDebugFilterState, DbgPrintReturnControlC,
 *              RtlUnhandledExceptionFilter, RtlUnhandledExceptionFilter2,
 *              RtlCaptureStackContext, RtlAssert2, RtlApplicationVerifierStop, RtlDebugPrintTimes
 *   stack db   RtlInitializeStackTraceDataBase, RtlLogStackBackTrace,
 *              RtlQueryProcessBackTraceInformation
 *   tracedb    RtlTraceDatabaseCreate, RtlTraceDatabaseDestroy, RtlTraceDatabaseAdd,
 *              RtlTraceDatabaseFind, RtlTraceDatabaseEnumerate, RtlTraceDatabaseLock,
 *              RtlTraceDatabaseUnlock, RtlTraceDatabaseValidate
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "nt_internal.h"
#include "ntdll_alpc_internal.h"
#include "etw_int.h"
#include "util/code_ptr.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/plain_lock.h"
#include "util/readlink_str.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <deque>
#include <memory>
#include <new>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern "C" WINAPI USHORT tt_backtrace_from(void *ctxp, ULONG skip, ULONG n, void **frames, ULONG *hash);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern "C" WINAPI void tt_RtlCaptureContext(CONTEXT *);

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017;

#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

void safe_copy_cstr(const void *src, char *dst, size_t cap, const char *fallback)
{
    if (!cap) return;
    if (!src) {
        snprintf(dst, cap, "%s", fallback);
        return;
    }
    std::string s;
    snprintf(dst, cap, "%s", tt_read_guest_astr((const char *)src, s) ? s.c_str() : "<bad-ptr>");
}

using RTL_DEBUG_INFO_ = tt_rtl_debug_info;

/* Walk PE caller stack frames from the top-level export's frame pointer ({saved_bp, ret_addr}) */
[[gnu::noinline]] USHORT capture_pe_caller_bt(void *export_fp, ULONG max_frames, void **bt)
{
    if (!export_fp || !bt || !max_frames) return 0;
#if TT_64
    alignas(16) CONTEXT ctx = {};
    tt_RtlCaptureContext(&ctx);
    uintptr_t *fp = (uintptr_t *)export_fp;
    ctx.Rbp = (DWORD64)fp[0];
    ctx.Rip = (DWORD64)fp[1];
    ctx.Rsp = (DWORD64)(uintptr_t)(fp + 2);
    return tt_backtrace_from(&ctx, 0, max_frames, bt, nullptr);
#else
    return tt_backtrace_from(export_fp, 0, max_frames, bt, nullptr);
#endif
}

} // namespace

/* ================================================================== Debug / EH / Verifier */

static WINAPI NTSTATUS tt_DbgQueryDebugFilterState(ULONG component_id, ULONG level)
{
    API(fn, "ntdll", NtQueryDebugFilterState, NTSTATUS (WINAPI *NtQueryDebugFilterState_t)(ULONG, ULONG));
    return fn ? fn(component_id, level) : 0;
}

static WINAPI NTSTATUS tt_DbgSetDebugFilterState(ULONG component_id, ULONG level, BOOLEAN state)
{
    API(fn, "ntdll", NtSetDebugFilterState, NTSTATUS (WINAPI *NtSetDebugFilterState_t)(ULONG, ULONG, BOOLEAN));
    return fn ? fn(component_id, level, state) : ST_INVALID_PARAMETER;
}

static CDECL ULONG tt_DbgPrintReturnControlC(const char *fmt, ...)
{
    API(fn, "ntdll", vDbgPrintEx, ULONG (WINAPI *vDbgPrintEx_t)(ULONG, ULONG, const char *, void *));
    if (!fn) return 0;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    ULONG r = fn(~0u, 0, fmt, (void *)ap);
    tt_va_end(ap);
    return r;
}

static WINAPI LONG tt_RtlUnhandledExceptionFilter(EXCEPTION_POINTERS *ep)
{
    NTSTATUS pst = 0;
    if (!ep || !tt_probe_read_range(ep, sizeof(*ep), &pst)) return 0 /* EXCEPTION_CONTINUE_SEARCH */;
    API(fn, "kernel32", UnhandledExceptionFilter, LONG (WINAPI *UnhandledExceptionFilter_t)(EXCEPTION_POINTERS *));
    return fn ? fn(ep) : 0;
}

static WINAPI LONG tt_RtlUnhandledExceptionFilter2(EXCEPTION_POINTERS *ep, ULONG flags)
{
    if (tt_debug) {
        TT_TRACE("RtlUnhandledExceptionFilter2(%p, flags=%#lx)\n", ep, (unsigned long)flags);
    }
    return tt_RtlUnhandledExceptionFilter(ep);
}

struct RTL_STACK_CONTEXT_ENTRY_ {
    ULONG_PTR Address;
    ULONG_PTR Data;
};
struct RTL_STACK_CONTEXT_ {
    ULONG NumberOfFrames;
    RTL_STACK_CONTEXT_ENTRY_ Entry[1];
};
static_assert(sizeof(RTL_STACK_CONTEXT_ENTRY_) == (TT_64 ? 16 : 8), "RTL_STACK_CONTEXT_ENTRY size");

[[gnu::noinline, gnu::optimize("no-omit-frame-pointer")]] static WINAPI ULONG tt_RtlCaptureStackContext(ULONG_PTR *instruction_ptr, void *stack_ptr, RTL_STACK_CONTEXT_ *ctx)
{
    (void)stack_ptr;
    NTSTATUS pst = 0;
    if (!ctx) return 0;
    ULONG max_frames = 0;
    if (!tt_probe_read_val(&ctx->NumberOfFrames, &max_frames, &pst)) return 0;
    if (max_frames == 0) return 0;
    size_t entries_bytes = 0, total_bytes = 0;
    if (__builtin_mul_overflow((size_t)max_frames, sizeof(RTL_STACK_CONTEXT_ENTRY_), &entries_bytes) ||
        __builtin_add_overflow(offsetof(RTL_STACK_CONTEXT_, Entry), entries_bytes, &total_bytes)) return 0;
    if (!tt_probe_write_range(ctx, total_bytes, &pst)) return 0;

    /* tt_backtrace_from returns USHORT (max 65535 frames). */
    ULONG cap = max_frames > 0xFFFFu ? 0xFFFFu : max_frames;
    void *sbuf[64] = {};
    tt::Malloc<void *> hbuf(cap > 64 ? (void **)calloc(cap, sizeof(void *)) : nullptr);
    void **bt = sbuf;
    if (cap > 64) {
        if (!hbuf) return 0;
        bt = hbuf.get();
    }
    USHORT captured = capture_pe_caller_bt(__builtin_frame_address(0), cap, bt);
    for (USHORT i = 0; i < captured; i++) {
        ctx->Entry[i].Address = (ULONG_PTR)bt[i];
        ctx->Entry[i].Data = 0;
    }
    ctx->NumberOfFrames = captured;
    if (instruction_ptr && tt_probe_write_range(instruction_ptr, sizeof(ULONG_PTR), &pst)) {
        *instruction_ptr = captured ? (ULONG_PTR)bt[0] : 0;
    }
    return captured;
}

static WINAPI void tt_RtlAssert2(void *failed_assertion, void *file_name, ULONG line_number, const char *message, ULONG flags)
{
    (void)flags;
    API(fn, "ntdll", RtlAssert, void (WINAPI *RtlAssert_t)(void *, void *, ULONG, const char *));
    if (fn) {
        fn(failed_assertion, file_name, line_number, message);
        return;
    }
    if (__builtin_expect(tt_debug, 0)) {
        char a_buf[128], f_buf[128], m_buf[128];
        safe_copy_cstr(failed_assertion, a_buf, sizeof(a_buf), "(null)");
        safe_copy_cstr(file_name, f_buf, sizeof(f_buf), "(null)");
        safe_copy_cstr(message, m_buf, sizeof(m_buf), "");
        TT_TRACE("RtlAssert2: %s at %s:%lu (%s) flags=%#lx\n", a_buf, f_buf, (unsigned long)line_number, m_buf, (unsigned long)flags);
    }
}

static WINAPI void tt_RtlApplicationVerifierStop(
    ULONG_PTR code, const char *message,
    ULONG_PTR p1, const char *d1,
    ULONG_PTR p2, const char *d2,
    ULONG_PTR p3, const char *d3,
    ULONG_PTR p4, const char *d4)
{
    if (__builtin_expect(tt_debug, 0)) {
        char msg[128], s1[64], s2[64], s3[64], s4[64];
        safe_copy_cstr(message, msg, sizeof(msg), "(null)");
        safe_copy_cstr(d1, s1, sizeof(s1), "");
        safe_copy_cstr(d2, s2, sizeof(s2), "");
        safe_copy_cstr(d3, s3, sizeof(s3), "");
        safe_copy_cstr(d4, s4, sizeof(s4), "");
        TT_TRACE("VERIFIER STOP %#lx: %s | %s=%#lx %s=%#lx %s=%#lx %s=%#lx\n",
                 (unsigned long)code, msg,
                 s1, (unsigned long)p1, s2, (unsigned long)p2,
                 s3, (unsigned long)p3, s4, (unsigned long)p4);
    }
    uint8_t *peb = tt_current_peb();
    uint8_t bd = 0;
    if (peb && tt_peek_u8(peb + PEB_BeingDebugged, &bd) && bd) {
        ULONG_PTR args[5] = { code, p1, p2, p3, p4 };
        tt_RaiseException(0xC0000421u /* STATUS_VERIFIER_STOP */, 0, 5, args);
    }
}

static WINAPI BOOLEAN tt_RtlDebugPrintTimes(void)
{
    struct rusage ru = {};
    if (__builtin_expect(tt_debug, 0) && getrusage(RUSAGE_SELF, &ru) == 0) {
        TT_TRACE("RtlDebugPrintTimes: user=%ld.%06lds sys=%ld.%06lds\n",
                 (long)ru.ru_utime.tv_sec, (long)ru.ru_utime.tv_usec,
                 (long)ru.ru_stime.tv_sec, (long)ru.ru_stime.tv_usec);
    }
    return TRUE;
}

/* ================================================================== StackTrace Database */

namespace {

constexpr USHORT kMaxStackDepth = 32;

struct RTL_PROCESS_BACKTRACE_INFORMATION_ {
    void  *SymbolicBackTrace;
    ULONG  TraceCount;
    USHORT Index;
    USHORT Depth;
    void  *BackTrace[kMaxStackDepth];
};
static_assert(sizeof(RTL_PROCESS_BACKTRACE_INFORMATION_) == (TT_64 ? 0x110 : 0x8C), "RTL_PROCESS_BACKTRACE_INFORMATION size");

struct RTL_PROCESS_BACKTRACES_ {
    ULONG CommittedMemory;
    ULONG ReservedMemory;
    ULONG NumberOfBackTraceLookups;
    ULONG NumberOfBackTraces;
    RTL_PROCESS_BACKTRACE_INFORMATION_ BackTraces[1];
};
static_assert(offsetof(RTL_PROCESS_BACKTRACES_, BackTraces) == 16, "RTL_PROCESS_BACKTRACES.BackTraces");

struct StackTraceRecord {
    ULONG trace_count;
    USHORT index;
    USHORT depth;
    void *frames[kMaxStackDepth];
};

struct StackTraceDBState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool initialized = false;
    ULONG committed = 0;
    ULONG reserved = 0;
    ULONG lookups = 0;
    std::vector<StackTraceRecord> records;
};

StackTraceDBState g_stdb;

} // namespace

static WINAPI NTSTATUS tt_RtlInitializeStackTraceDataBase(void *commit_base, SIZE_T commit_size, SIZE_T reserve_size)
{
    NTSTATUS pst = 0;
    if (reserve_size && commit_size > reserve_size) return ST_INVALID_PARAMETER;
    if (commit_base && commit_size) {
        size_t probe_len = commit_size > 4096 ? 4096 : (size_t)commit_size;
        if (!tt_probe_write_range(commit_base, probe_len, &pst)) return pst;
    }
    tt::ScopedLock l(g_stdb.lock);
    g_stdb.initialized = true;
    g_stdb.committed = commit_size > 0xFFFFFFFFu ? 0xFFFFFFFFu : (ULONG)commit_size;
    g_stdb.reserved = reserve_size > 0xFFFFFFFFu ? 0xFFFFFFFFu : (ULONG)reserve_size;
    if (!g_stdb.committed) g_stdb.committed = 65536u;
    if (!g_stdb.reserved) g_stdb.reserved = g_stdb.committed;
    return ST_SUCCESS;
}

[[gnu::noinline, gnu::optimize("no-omit-frame-pointer")]] static WINAPI USHORT tt_RtlLogStackBackTrace(void)
{
    void *bt[kMaxStackDepth] = {};
    USHORT depth = capture_pe_caller_bt(__builtin_frame_address(0), kMaxStackDepth, bt);
    if (!depth) return 0;

    tt::SysvScopedLock l(g_stdb.lock);
    if (!g_stdb.initialized) {
        g_stdb.initialized = true;
        g_stdb.committed = 65536u;
        g_stdb.reserved = 1024u * 1024u;
    }
    g_stdb.lookups++;
    for (auto &rec : g_stdb.records) {
        if (rec.depth == depth && memcmp(rec.frames, bt, (size_t)depth * sizeof(void *)) == 0) {
            rec.trace_count++;
            return rec.index;
        }
    }
    if (g_stdb.records.size() >= 0xFFFFu) return 0;
    if (!tt::try_vec_grow(g_stdb.records, g_stdb.records.size() + 1)) return 0;
    StackTraceRecord rec = {};
    rec.trace_count = 1;
    rec.index = (USHORT)(g_stdb.records.size() + 1);
    rec.depth = depth;
    memcpy(rec.frames, bt, (size_t)depth * sizeof(void *));
    g_stdb.records.push_back(rec);
    return rec.index;
}

static WINAPI NTSTATUS tt_RtlQueryProcessBackTraceInformation(RTL_DEBUG_INFO_ *buf)
{
    NTSTATUS pst = 0;
    if (!buf) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(buf, sizeof(RTL_DEBUG_INFO_), &pst)) return pst;
    if (buf->ViewBaseClient != buf || buf->ViewSize < sizeof(RTL_DEBUG_INFO_)) return ST_INVALID_PARAMETER;

    ULONG committed = 0, reserved = 0, lookups = 0;
    std::vector<StackTraceRecord> snap;
    {
        tt::SysvScopedLock l(g_stdb.lock);
        committed = g_stdb.committed;
        reserved = g_stdb.reserved;
        lookups = g_stdb.lookups;
        if (!tt::try_vec_grow(snap, g_stdb.records.size())) return ST_NO_MEMORY;
        snap.assign(g_stdb.records.begin(), g_stdb.records.end());
    }

    SIZE_T need = offsetof(RTL_PROCESS_BACKTRACES_, BackTraces);
    SIZE_T arr_sz = 0;
    if (__builtin_mul_overflow((SIZE_T)snap.size(), sizeof(RTL_PROCESS_BACKTRACE_INFORMATION_), &arr_sz) ||
        __builtin_add_overflow(need, arr_sz, &need))
        return ST_NO_MEMORY;

    NTSTATUS alloc_err = ST_NO_MEMORY;
    RTL_PROCESS_BACKTRACES_ *out = (RTL_PROCESS_BACKTRACES_ *)tt_dbg_buf_alloc(buf, need, &alloc_err);
    if (!out) return alloc_err;
    out->CommittedMemory = committed;
    out->ReservedMemory = reserved;
    out->NumberOfBackTraceLookups = lookups;
    out->NumberOfBackTraces = (ULONG)snap.size();
    for (size_t i = 0; i < snap.size(); i++) {
        RTL_PROCESS_BACKTRACE_INFORMATION_ &dst = out->BackTraces[i];
        dst.SymbolicBackTrace = nullptr;
        dst.TraceCount = snap[i].trace_count;
        dst.Index = snap[i].index;
        dst.Depth = snap[i].depth;
        memcpy(dst.BackTrace, snap[i].frames, (size_t)snap[i].depth * sizeof(void *));
    }
    buf->BackTraces = out;
    return ST_SUCCESS;
}

/* ================================================================== RtlTraceDatabase* */

namespace {

constexpr ULONG kTraceDbMagic = 0xABCDAAAAu;
constexpr ULONG kTraceBlockMagic = 0xABCDCCCCu;

typedef ULONG (WINAPI *RTL_TRACE_HASH_FN)(ULONG count, void **trace);

struct RTL_TRACE_BLOCK_ {
    ULONG Magic;
    ULONG Count;
    ULONG Size;
    ULONG UserCount;
    ULONG UserSize;
    void *UserContext;
    RTL_TRACE_BLOCK_ *Next;
    void **Trace;
};
static_assert(offsetof(RTL_TRACE_BLOCK_, Next) == (TT_64 ? 0x20 : 0x18), "RTL_TRACE_BLOCK.Next");
static_assert(sizeof(RTL_TRACE_BLOCK_) == (TT_64 ? 0x30 : 0x20), "RTL_TRACE_BLOCK size");

struct RTL_TRACE_ENUMERATE_ {
    void *Database;
    ULONG_PTR Index;
    RTL_TRACE_BLOCK_ *Block;
};
static_assert(sizeof(RTL_TRACE_ENUMERATE_) == (TT_64 ? 0x18 : 0x0C), "RTL_TRACE_ENUMERATE size");

struct RTL_TRACE_DATABASE_ {
    ULONG Magic;
    ULONG Flags;
    ULONG Tag;
    ULONG NoOfBuckets;
    SIZE_T MaximumSize;
    SIZE_T CurrentSize;
    SIZE_T NoOfTraces;
    RTL_TRACE_HASH_FN HashFunction;
    tt::CallMutex Lock;
    uint64_t LockOwner;
    ULONG LockDepth;
    RTL_TRACE_BLOCK_ **Buckets;
    LONG Refs;
    bool Destroying;
    RTL_TRACE_DATABASE_ *RetiredNext;
};

ULONG default_trace_hash(ULONG count, void **trace)
{
    uint64_t h = 14695981039346656037ull;
    for (ULONG i = 0; i < count; i++) {
        uint64_t v = (uint64_t)(uintptr_t)trace[i];
        h ^= v;
        h *= 1099511628211ull;
    }
    return (ULONG)(h ^ (h >> 32));
}

pthread_mutex_t g_trace_db_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<RTL_TRACE_DATABASE_ *> g_trace_dbs;
RTL_TRACE_DATABASE_ *g_retired_trace_dbs = nullptr;

void drain_retired_trace_dbs();
TT_RETIRE_DRAIN_HOOK(g_trace_db_drain_hook, drain_retired_trace_dbs)

void repush_retired_trace_dbs(void *p)
{
    auto *list = static_cast<RTL_TRACE_DATABASE_ *>(p);
    if (!list) return;
    RTL_TRACE_DATABASE_ *tail = list;
    while (tail->RetiredNext) tail = tail->RetiredNext;
    {
        tt::PlainLock l(g_trace_db_lock);
        tail->RetiredNext = g_retired_trace_dbs;
        __atomic_store_n(&g_retired_trace_dbs, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_trace_db_drain_hook);
}

void drain_retired_trace_dbs()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_trace_dbs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_trace_db_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, repush_retired_trace_dbs, /*at_end=*/true);
    RTL_TRACE_DATABASE_ *list = nullptr;
    {
        tt::SysvScopedLock l(g_trace_db_lock);
        list = g_retired_trace_dbs;
        __atomic_store_n(&g_retired_trace_dbs, (RTL_TRACE_DATABASE_ *)nullptr, __ATOMIC_RELEASE);
        for (RTL_TRACE_DATABASE_ *db = list; db; db = db->RetiredNext)
            g_trace_dbs.erase(db);
        repush_u.held(list);
    }
    while (list) {
        RTL_TRACE_DATABASE_ *cur = list;
        {
            tt::NoStop ns;
            list = cur->RetiredNext;
            cur->RetiredNext = nullptr;
            repush_u.held(list);
        }
        cur->Lock.~CallMutex();
        tt_heap_free(cur);
    }
    repush_u.end();
}

bool acquire_trace_db(RTL_TRACE_DATABASE_ *db, bool allow_destroying = false)
{
    if (!db) return false;
    tt::SysvScopedLock l(g_trace_db_lock);
    if (!g_trace_dbs.count(db) || db->Refs <= 0) return false;
    if (!allow_destroying) {
        if (db->Destroying || __atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic ||
            db->NoOfBuckets == 0 || db->Buckets == nullptr)
            return false;
    }
    db->Refs++;
    return true;
}

void release_trace_db(RTL_TRACE_DATABASE_ *db)
{
    if (!db) return;
    bool destroy_now = false;
    {
        tt::SysvScopedLock l(g_trace_db_lock);
        if (--db->Refs == 0) {
            g_trace_dbs.erase(db);
            destroy_now = true;
        }
    }
    if (destroy_now) {
        tt_heap_free(db);
    }
}

void release_trace_db_undo(void *p)
{
    auto *db = static_cast<RTL_TRACE_DATABASE_ *>(p);
    if (!db) return;
    /* at_end=true runs under tt_nosuspend >= 1 even on SEH/longjmp unwind: PlainLock + retire only. */
    bool retired = false;
    {
        tt::PlainLock l(g_trace_db_lock);
        if (--db->Refs == 0) {
            db->RetiredNext = g_retired_trace_dbs;
            __atomic_store_n(&g_retired_trace_dbs, db, __ATOMIC_RELEASE);
            retired = true;
        }
    }
    if (retired) tt_retire_drain_mark(&g_trace_db_drain_hook);
}
void trace_free_undo(void *p) { free(p); }

struct TraceHeapGuard {
    void *p = nullptr;
    ~TraceHeapGuard() { free(p); }
    TraceHeapGuard() = default;
    TraceHeapGuard(const TraceHeapGuard &) = delete;
    TraceHeapGuard &operator=(const TraceHeapGuard &) = delete;
};

struct TraceDbRef {
    tt::UnwindUndo undo_;
    RTL_TRACE_DATABASE_ *db = nullptr;
    [[gnu::noinline]] void acquire(RTL_TRACE_DATABASE_ *d, bool allow_destroying)
    {
        tt::NoStop ns;
        if (acquire_trace_db(d, allow_destroying)) {
            db = d;
            undo_.held(d);
        }
    }
    [[gnu::noinline]] void release()
    {
        RTL_TRACE_DATABASE_ *d = db;
        if (!d) return;
        bool retired = false;
        {
            tt::NoStop ns;
            db = nullptr;
            undo_.end();
            {
                tt::PlainLock l(g_trace_db_lock);
                if (--d->Refs == 0) {
                    d->RetiredNext = g_retired_trace_dbs;
                    g_retired_trace_dbs = d;
                    retired = true;
                }
            }
            if (retired) tt_retire_drain_mark(&g_trace_db_drain_hook);
        }
        if (retired) drain_retired_trace_dbs();
    }
    __attribute__((always_inline)) explicit TraceDbRef(RTL_TRACE_DATABASE_ *d, bool allow_destroying = false)
        : undo_(nullptr, release_trace_db_undo, /*at_end=*/true)
    {
        acquire(d, allow_destroying);
    }
    __attribute__((always_inline)) ~TraceDbRef() { release(); }
    __attribute__((always_inline)) void detach()
    {
        db = nullptr;
        undo_.end();
    }
    explicit operator bool() const { return db != nullptr; }
    TraceDbRef(const TraceDbRef &) = delete;
    TraceDbRef &operator=(const TraceDbRef &) = delete;
};

bool compute_trace_hash_staged(RTL_TRACE_DATABASE_ *db, ULONG count, void **local_trace,
                               size_t trace_bytes, void *heap_p, ULONG *out_hash)
{
    RTL_TRACE_HASH_FN hfn = db->HashFunction;
    if (!hfn) {
        *out_hash = default_trace_hash(count, local_trace);
        return true;
    }
    if (!tt_code_callable((const void *)hfn)) return false;

    if (count <= 64u) {
        tt::GuestScratch<void *[64]> g_sc;
        if (!g_sc) return false;
        void **guest_trace = *g_sc.get();
        memcpy(guest_trace, local_trace, trace_bytes);
        tt::UnwindUndo heap_guard(heap_p, trace_free_undo, false);
        tt::UnwindUndo guest_guard(g_sc.heap ? (void *)g_sc.get() : nullptr,
                                   [](void *p) { if (p) tt_heap_free(p); }, false);
        ULONG h;
        {
            tt::AppCall app;
            h = hfn(count, guest_trace);
        }
        guest_guard.end();
        heap_guard.end();
        *out_hash = h;
        return true;
    }

    void *guest_heap = tt_heap_alloc(trace_bytes, false);
    if (!guest_heap) return false;
    memcpy(guest_heap, local_trace, trace_bytes);
    tt::UnwindUndo heap_guard(heap_p, trace_free_undo, false);
    tt::UnwindUndo guest_guard(guest_heap, [](void *p) { if (p) tt_heap_free(p); }, false);
    ULONG h;
    {
        tt::AppCall app;
        h = hfn(count, (void **)guest_heap);
    }
    guest_guard.end();
    heap_guard.end();
    tt_heap_free(guest_heap);
    *out_hash = h;
    return true;
}

} // namespace

static WINAPI RTL_TRACE_DATABASE_ *tt_RtlTraceDatabaseCreate(ULONG buckets, SIZE_T max_size, ULONG flags, ULONG tag, RTL_TRACE_HASH_FN hash_fn)
{
    if (buckets == 0) return nullptr;
    size_t bucket_bytes = 0;
    if (__builtin_mul_overflow((size_t)buckets, sizeof(RTL_TRACE_BLOCK_ *), &bucket_bytes)) return nullptr;
    size_t init_bytes = 0;
    if (__builtin_add_overflow(sizeof(RTL_TRACE_DATABASE_), bucket_bytes, &init_bytes)) return nullptr;
    if (max_size && max_size < init_bytes) return nullptr;

    RTL_TRACE_DATABASE_ *db = (RTL_TRACE_DATABASE_ *)tt_heap_alloc(sizeof(RTL_TRACE_DATABASE_), true);
    if (!db) return nullptr;
    db->Buckets = (RTL_TRACE_BLOCK_ **)tt_heap_alloc(bucket_bytes, true);
    if (!db->Buckets) {
        tt_heap_free(db);
        return nullptr;
    }

    new (&db->Lock) tt::CallMutex();

    db->Flags = flags;
    db->Tag = tag;
    db->NoOfBuckets = buckets;
    db->MaximumSize = max_size;
    db->CurrentSize = init_bytes;
    db->NoOfTraces = 0;
    db->HashFunction = hash_fn;
    db->LockOwner = 0;
    db->LockDepth = 0;
    db->Refs = 1;
    db->Destroying = false;
    __atomic_store_n(&db->Magic, kTraceDbMagic, __ATOMIC_RELEASE);
    {
        tt::SysvScopedLock l(g_trace_db_lock);
        if (!tt::try_hash_insert_probe(g_trace_dbs)) {
            l.unlock();
            __atomic_store_n(&db->Magic, 0u, __ATOMIC_RELEASE);
            db->Lock.~CallMutex();
            tt_heap_free(db->Buckets);
            tt_heap_free(db);
            return nullptr;
        }
        g_trace_dbs.insert(db);
    }
    return db;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseDestroy(RTL_TRACE_DATABASE_ *db)
{
    if (!db) return FALSE;
    {
        tt::SysvScopedLock l(g_trace_db_lock);
        if (!g_trace_dbs.count(db) || db->Destroying) return FALSE;
        db->Destroying = true;
    }
    RTL_TRACE_BLOCK_ **buckets = nullptr;
    ULONG nb = 0;
    {
        tt::CallLock<tt::CallMutex> lk(&db->Lock);
        __atomic_store_n(&db->Magic, 0u, __ATOMIC_RELEASE);
        buckets = db->Buckets;
        nb = db->NoOfBuckets;
        db->Buckets = nullptr;
        db->NoOfBuckets = 0;
    }
    if (buckets) {
        for (ULONG i = 0; i < nb; i++) {
            RTL_TRACE_BLOCK_ *b = buckets[i];
            while (b) {
                RTL_TRACE_BLOCK_ *nxt = b->Next;
                b->Magic = 0;
                tt_heap_free(b);
                b = nxt;
            }
        }
        tt_heap_free(buckets);
    }
    release_trace_db(db);
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseAdd(RTL_TRACE_DATABASE_ *db, ULONG count, void **trace, RTL_TRACE_BLOCK_ **out_block)
{
    NTSTATUS pst = 0;
    if (!db) return FALSE;
    TraceDbRef ref(db);
    if (!ref) return FALSE;
    if (count == 0) return FALSE;
    size_t trace_bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(void *), &trace_bytes)) return FALSE;
    if (!trace || !tt_probe_read_range(trace, trace_bytes, &pst)) return FALSE;
    if (out_block && !tt_probe_write_range(out_block, sizeof(*out_block), &pst)) return FALSE;

    /* Copy trace before computing hash / acquiring lock to avoid TOCTOU or lock-held AppCall */
    void *stack_trace[64];
    void **local_trace = stack_trace;
    TraceHeapGuard heap_trace;
    if (count > 64) {
        heap_trace.p = malloc(trace_bytes);
        if (!heap_trace.p) return FALSE;
        local_trace = (void **)heap_trace.p;
    }
    if (!tt_peek_copy(local_trace, trace, trace_bytes)) return FALSE;
    ULONG h = 0;
    if (!compute_trace_hash_staged(db, count, local_trace, trace_bytes, heap_trace.p, &h))
        return FALSE;

    size_t alloc_sz = 0;
    if (__builtin_add_overflow(sizeof(RTL_TRACE_BLOCK_), trace_bytes, &alloc_sz))
        return FALSE;

    RTL_TRACE_BLOCK_ *res_blk = nullptr;
    {
        tt::CallLock<tt::CallMutex> lk(&db->Lock);
        if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic)
            return FALSE;
        ULONG bidx = h % db->NoOfBuckets;
        for (RTL_TRACE_BLOCK_ *b = db->Buckets[bidx]; b; b = b->Next) {
            if (b->Size == count && memcmp(b->Trace, local_trace, trace_bytes) == 0) {
                b->Count++;
                res_blk = b;
                break;
            }
        }
        if (!res_blk && db->MaximumSize &&
            (alloc_sz > db->MaximumSize || db->CurrentSize > db->MaximumSize - alloc_sz))
            return FALSE;
    }
    if (!res_blk) {
        /* Guest heap keeps blk and blk->Trace <= tt_probe_user_max() on non-LAA i386 (allocated outside CallLock). */
        RTL_TRACE_BLOCK_ *blk = (RTL_TRACE_BLOCK_ *)tt_heap_alloc(alloc_sz, true);
        if (!blk) return FALSE;
        blk->Magic = kTraceBlockMagic;
        blk->Count = 1;
        blk->Size = count;
        blk->Trace = (void **)(blk + 1);
        memcpy(blk->Trace, local_trace, trace_bytes);
        RTL_TRACE_BLOCK_ *discard = nullptr;
        {
            tt::CallLock<tt::CallMutex> lk(&db->Lock);
            if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
                discard = blk;
            } else {
                ULONG bidx = h % db->NoOfBuckets;
                for (RTL_TRACE_BLOCK_ *b = db->Buckets[bidx]; b; b = b->Next) {
                    if (b->Size == count && memcmp(b->Trace, local_trace, trace_bytes) == 0) {
                        b->Count++;
                        res_blk = b;
                        discard = blk;
                        break;
                    }
                }
                if (!res_blk) {
                    if (db->MaximumSize &&
                        (alloc_sz > db->MaximumSize || db->CurrentSize > db->MaximumSize - alloc_sz)) {
                        discard = blk;
                    } else {
                        blk->Next = db->Buckets[bidx];
                        db->Buckets[bidx] = blk;
                        db->NoOfTraces++;
                        db->CurrentSize += alloc_sz;
                        res_blk = blk;
                    }
                }
            }
        }
        if (discard) tt_heap_free(discard);
        if (!res_blk) return FALSE;
    }
    if (out_block && !tt_poke_copy(out_block, &res_blk, sizeof res_blk)) return FALSE;
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseFind(RTL_TRACE_DATABASE_ *db, ULONG count, void **trace, RTL_TRACE_BLOCK_ **out_block)
{
    NTSTATUS pst = 0;
    if (!db) return FALSE;
    TraceDbRef ref(db);
    if (!ref) return FALSE;
    if (count == 0) return FALSE;
    size_t trace_bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(void *), &trace_bytes)) return FALSE;
    if (!trace || !tt_probe_read_range(trace, trace_bytes, &pst)) return FALSE;
    if (out_block && !tt_probe_write_range(out_block, sizeof(*out_block), &pst)) return FALSE;

    void *stack_trace[64];
    void **local_trace = stack_trace;
    TraceHeapGuard heap_trace;
    if (count > 64) {
        heap_trace.p = malloc(trace_bytes);
        if (!heap_trace.p) return FALSE;
        local_trace = (void **)heap_trace.p;
    }
    if (!tt_peek_copy(local_trace, trace, trace_bytes)) return FALSE;
    ULONG h = 0;
    if (!compute_trace_hash_staged(db, count, local_trace, trace_bytes, heap_trace.p, &h))
        return FALSE;

    RTL_TRACE_BLOCK_ *found = nullptr;
    {
        tt::CallLock<tt::CallMutex> lk(&db->Lock);
        if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic)
            return FALSE;
        ULONG bidx = h % db->NoOfBuckets;
        for (RTL_TRACE_BLOCK_ *b = db->Buckets[bidx]; b; b = b->Next) {
            if (b->Size == count && memcmp(b->Trace, local_trace, trace_bytes) == 0) {
                found = b;
                break;
            }
        }
    }
    if (out_block && !tt_poke_copy(out_block, &found, sizeof found)) return FALSE;
    return found != nullptr ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseEnumerate(RTL_TRACE_DATABASE_ *db, RTL_TRACE_ENUMERATE_ *enumerator, RTL_TRACE_BLOCK_ **out_block)
{
    NTSTATUS pst = 0;
    if (!db) return FALSE;
    TraceDbRef ref(db);
    if (!ref) return FALSE;
    if (!enumerator || !tt_probe_write_range(enumerator, sizeof(*enumerator), &pst)) return FALSE;
    if (!out_block || !tt_probe_write_range(out_block, sizeof(*out_block), &pst)) return FALSE;

    RTL_TRACE_ENUMERATE_ en{};
    if (!tt_peek_copy(&en, enumerator, sizeof(en))) return FALSE;
    RTL_TRACE_BLOCK_ *cur = nullptr;
    {
        tt::CallLock<tt::CallMutex> lk(&db->Lock);
        if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic)
            return FALSE;

        if (en.Database == nullptr) {
            en.Database = db;
            en.Index = 0;
            en.Block = nullptr;
        } else if (en.Database != db) {
            return FALSE;
        }

        cur = en.Block;
        if (cur) {
            RTL_TRACE_BLOCK_ blk{};
            if (!tt_peek_copy(&blk, cur, sizeof(blk)) || blk.Magic != kTraceBlockMagic)
                return FALSE;
            cur = blk.Next;
            if (!cur) en.Index++;
        }
        while (!cur && en.Index < db->NoOfBuckets) {
            cur = db->Buckets[en.Index];
            if (!cur) en.Index++;
        }
        en.Block = cur;
    }
    if (!tt_poke_copy(enumerator, &en, sizeof(en)) || !tt_poke_copy(out_block, &cur, sizeof(cur)))
        return FALSE;
    return cur != nullptr ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseLock(RTL_TRACE_DATABASE_ *db)
{
    if (!db) return FALSE;
    TraceDbRef ref(db, false);
    if (!ref) return FALSE;
    tt::CallEntry lk(tt_call_mutex_unlock_unwind);
    lk.lock(&db->Lock, &db->Lock, /*finish=*/false);
    {
        tt::NoStop ns;
        if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
            lk.unlock(&db->Lock);
            return FALSE;
        }
        db->LockOwner = tt_cur_fiber_id_get();
        db->LockDepth++;
        lk.pop();
        ref.detach();
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseUnlock(RTL_TRACE_DATABASE_ *db)
{
    if (!db) return FALSE;
    TraceDbRef ref(db, true);
    if (!ref) return FALSE;
    if (!db->Lock.try_lock()) return FALSE;
    if (db->LockDepth == 0 || db->LockOwner != tt_cur_fiber_id_get()) {
        db->Lock.unlock();
        return FALSE;
    }
    db->LockDepth--;
    if (db->LockDepth == 0) db->LockOwner = 0;
    db->Lock.unlock(); /* release try_lock recursion */
    db->Lock.unlock(); /* release caller's Lock() acquisition */
    release_trace_db(db); /* release Lock()'s ref */
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseValidate(RTL_TRACE_DATABASE_ *db)
{
    if (!db) return FALSE;
    TraceDbRef ref(db);
    if (!ref) return FALSE;
    tt::CallLock<tt::CallMutex> lk(&db->Lock);
    if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic)
        return FALSE;
    SIZE_T counted = 0;
    bool ok = true;
    for (ULONG i = 0; i < db->NoOfBuckets && ok; i++) {
        for (RTL_TRACE_BLOCK_ *b = db->Buckets[i]; b; ) {
            RTL_TRACE_BLOCK_ blk{};
            if (!tt_peek_copy(&blk, b, sizeof(blk)) || blk.Magic != kTraceBlockMagic ||
                !blk.Trace || blk.Size == 0) {
                ok = false;
                break;
            }
            counted++;
            if (counted > db->NoOfTraces) {
                ok = false;
                break;
            }
            b = blk.Next;
        }
    }
    if (counted != db->NoOfTraces) ok = false;
    return ok ? TRUE : FALSE;
}

/* ================================================================== Etw* (19) + EvtInt* (2) */

namespace {

constexpr NTSTATUS ST_INVALID_HANDLE_   = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_NOT_FOUND_        = (NTSTATUS)0xC0000225;

struct EtwNotifReg {
    void *callback = nullptr;
    void *context = nullptr;
    ULONG type = 0;
};
pthread_mutex_t g_etw_mu = PTHREAD_MUTEX_INITIALIZER;
ULONG64 g_etw_next_handle = 0xE7000001ULL;
ULONG64 g_etw_next_inst = 1;
std::unordered_map<uint64_t, EtwNotifReg> g_etw_notifs;

ULONG query_cpu_mhz()
{
    static ULONG cached = 0;
    if (cached) return cached;
    ULONG mhz = 2400;
    if (FILE *f = fopen("/proc/cpuinfo", "re")) {
        std::string line;
        while (tt_getline_str(f, line)) {
            double v = 0;
            if (sscanf(line.c_str(), "cpu MHz : %lf", &v) == 1 && v >= 100.0 && v < 100000.0) {
                mhz = (ULONG)(v + 0.5);
                break;
            }
        }
        fclose(f);
    }
    cached = mhz;
    return mhz;
}

} // namespace

static WINAPI ULONG tt_EtwEventWriteFull(ULONG64 reg_h, const void *desc, USHORT prop,
                                         const void *act_id, const void *rel_id,
                                         ULONG count, const void *data)
{
    (void)prop;
    API(fn, "ntdll", EtwEventWriteTransfer,
        WINAPI ULONG (*EtwEventWriteTransfer_t)(ULONG64, const void *, const void *, const void *, ULONG, const void *));
    return fn ? fn(reg_h, desc, act_id, rel_id, count, data) : 0;
}

static WINAPI ULONG tt_EtwEventWriteStartScenario(ULONG64 reg_h, const void *desc, ULONG count, const void *data)
{
    return tt_EtwEventWriteFull(reg_h, desc, 0, nullptr, nullptr, count, data);
}

static WINAPI ULONG tt_EtwEventWriteEndScenario(ULONG64 reg_h, const void *desc, ULONG count, const void *data)
{
    return tt_EtwEventWriteFull(reg_h, desc, 0, nullptr, nullptr, count, data);
}

static WINAPI ULONG tt_EtwEventWriteNoRegistration(const void *prov_id, const void *desc,
                                                   ULONG count, const void *data)
{
    (void)count; (void)data;
    if (!prov_id || !desc) return 87 /* ERROR_INVALID_PARAMETER */;
    return 0;
}

static WINAPI ULONG tt_EtwWriteUMSecurityEvent(const void *desc, USHORT prop, ULONG count, const void *data)
{
    (void)prop; (void)count; (void)data;
    if (!desc) return 87;
    return 0;
}

static WINAPI NTSTATUS tt_EtwRegisterSecurityProvider(void) { return ST_SUCCESS; }

struct EVENT_INSTANCE_INFO_T_ {
    HANDLE RegHandle;
    ULONG InstanceId;
};

static WINAPI ULONG tt_EtwCreateTraceInstanceId(HANDLE reg_h, void *inst_info)
{
    if (!reg_h || !inst_info || !tt_mem_writable(inst_info, sizeof(EVENT_INSTANCE_INFO_T_))) {
        return 87;
    }
    pthread_mutex_lock(&g_etw_mu);
    ULONG seq = (ULONG)(g_etw_next_inst++);
    pthread_mutex_unlock(&g_etw_mu);
    EVENT_INSTANCE_INFO_T_ out{};
    out.RegHandle = reg_h;
    out.InstanceId = seq;
    if (!tt_poke_copy(inst_info, &out, sizeof out)) return 87;
    return 0;
}

static WINAPI ULONG tt_EtwTraceEventInstance(ULONG64 trace_h, const void *ev_hdr,
                                             const void *inst_info, const void *parent_info)
{
    if (!ev_hdr || !inst_info) return 87;
    if (!tt_mem_readable(ev_hdr, sizeof(USHORT)) ||
        !tt_mem_readable(inst_info, sizeof(EVENT_INSTANCE_INFO_T_))) return 87;
    USHORT hdr_size = 0;
    if (!tt_peek_copy(&hdr_size, ev_hdr, sizeof hdr_size)) return 87;
    if (hdr_size < 48 /* sizeof(EVENT_INSTANCE_HEADER) */ || !tt_mem_readable(ev_hdr, 48)) return 87;
    if (parent_info && !tt_mem_readable(parent_info, sizeof(EVENT_INSTANCE_INFO_T_))) return 87;
    return tt_etw_trace_event_instance(trace_h, ev_hdr, inst_info, parent_info);
}

static WINAPI NTSTATUS tt_EtwEnumerateProcessRegGuids(void *buf, ULONG size, ULONG *ret_len)
{
    NTSTATUS pst = 0;
    if (ret_len && !tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return pst;
    if (size && !tt_probe_write_range(buf, size, &pst)) return pst;
    if (ret_len) {
        ULONG z = 0;
        if (!tt_poke_copy(ret_len, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_EtwCheckCoverage(const void *guid)
{
    (void)guid;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_EtwDeliverDataBlock(void *block)
{
    NTSTATUS pst = 0;
    if (block && !tt_probe_read_range(block, sizeof(ULONG), &pst)) return pst;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_EtwProcessPrivateLoggerRequest(void *req)
{
    NTSTATUS pst = 0;
    if (!req) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(req, sizeof(ULONG), &pst)) return pst;
    return ST_SUCCESS;
}

static WINAPI ULONG tt_EtwSetMark(ULONG64 trace_h, const void *mark_info, ULONG size)
{
    (void)trace_h;
    NTSTATUS pst = 0;
    if (!mark_info || !size || !tt_probe_read_range(mark_info, size, &pst)) return 87;
    return 0;
}

static WINAPI NTSTATUS tt_EtwNotificationRegister(const void *guid, ULONG type, void *cb,
                                                  void *ctx, ULONG64 *reg_h)
{
    (void)guid;
    NTSTATUS pst = 0;
    if (!reg_h) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(reg_h, sizeof *reg_h, &pst)) return pst;
    pthread_mutex_lock(&g_etw_mu);
    if (!tt::try_hash_insert_probe(g_etw_notifs)) {
        pthread_mutex_unlock(&g_etw_mu);
        return ST_NO_MEMORY;
    }
    ULONG64 h = g_etw_next_handle++;
    g_etw_notifs[h] = { cb, ctx, type };
    pthread_mutex_unlock(&g_etw_mu);
    if (!tt_probe_poke_copy(reg_h, &h, sizeof h)) {
        pthread_mutex_lock(&g_etw_mu);
        g_etw_notifs.erase(h);
        pthread_mutex_unlock(&g_etw_mu);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_EtwNotificationUnregister(ULONG64 reg_h, void **ctx_out)
{
    NTSTATUS pst = 0;
    if (ctx_out && !tt_probe_write_range(ctx_out, sizeof *ctx_out, &pst)) return pst;
    void *z = nullptr;
    if (ctx_out && !tt_probe_poke_copy(ctx_out, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    pthread_mutex_lock(&g_etw_mu);
    auto it = g_etw_notifs.find(reg_h);
    if (it == g_etw_notifs.end()) {
        pthread_mutex_unlock(&g_etw_mu);
        return ST_INVALID_HANDLE_;
    }
    void *ctx = it->second.context;
    g_etw_notifs.erase(it);
    pthread_mutex_unlock(&g_etw_mu);
    if (ctx_out && !tt_probe_poke_copy(ctx_out, &ctx, sizeof ctx)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_EtwSendNotification(void *hdr, ULONG flags, void *data, void *reply, ULONG *reply_len)
{
    (void)flags; (void)data; (void)reply;
    NTSTATUS pst = 0;
    if (!hdr || !tt_probe_read_range(hdr, sizeof(ULONG), &pst)) return pst ? pst : ST_INVALID_PARAMETER;
    if (reply_len) {
        if (!tt_probe_write_range(reply_len, sizeof *reply_len, &pst)) return pst;
        *reply_len = 0;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_EtwReplyNotification(void *hdr)
{
    NTSTATUS pst = 0;
    if (!hdr || !tt_probe_read_range(hdr, sizeof(ULONG), &pst)) return pst ? pst : ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}

static WINAPI HANDLE tt_EtwpCreateEtwThread(void *start_routine, void *param)
{
    if (!start_routine) return nullptr;
    tt::KeepLastError keep;
    API(ct, "kernel32", CreateThread, WINAPI HANDLE (*CreateThread_t)(void *, SIZE_T, void *, void *, DWORD, DWORD *));
    return ct ? ct(nullptr, 0, start_routine, param, 0, nullptr) : nullptr;
}

static WINAPI NTSTATUS tt_EtwpGetCpuSpeed(ULONG *speed_mhz)
{
    NTSTATUS pst = 0;
    if (!speed_mhz) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(speed_mhz, sizeof *speed_mhz, &pst)) return pst;
    *speed_mhz = query_cpu_mhz();
    return ST_SUCCESS;
}

static WINAPI ULONG tt_EvtIntReportEventAndSourceAsync(ULONG64 handle, const void *src, ULONG flags,
                                                       ULONG level, ULONG64 keyword, ULONG event_id,
                                                       ULONG param_count, const void *params, const void *extra)
{
    (void)handle; (void)src; (void)flags; (void)level; (void)keyword; (void)event_id;
    (void)param_count; (void)params; (void)extra;
    return 0;
}

static WINAPI ULONG tt_EvtIntReportAuthzEventAndSourceAsync(ULONG64 handle, const void *src, ULONG flags,
                                                            ULONG level, ULONG64 keyword, ULONG event_id,
                                                            ULONG param_count, const void *params, const void *extra)
{
    (void)handle; (void)src; (void)flags; (void)level; (void)keyword; (void)event_id;
    (void)param_count; (void)params; (void)extra;
    return 0;
}

/* ================================================================== Alpc* (12) */

namespace {

struct ALPC_COMPLETION_LIST_HEADER_ {
    ULONG64 StartMagic;
    ULONG TotalSize;
    ULONG ListOffset;
    ULONG ListSize;
    ULONG BitmapOffset;
    ULONG BitmapSize;
    ULONG DataOffset;
    ULONG DataSize;
    ULONG AttributeFlags;
    ULONG AttributeSize;
};
struct ALPC_MSG_ATTR_HDR_ {
    ULONG AllocatedAttributes;
    ULONG ValidAttributes;
};
struct AlpcClSlot {
    ULONG offset = 0;
    ULONG total_len = 0;
    uintptr_t attr_ptr = 0;
    uintptr_t msg_ptr = 0;
    ULONG msg_id = 0;
};
struct AlpcCompletionListObj {
    LONG refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    void *chan = nullptr;
    void *buffer = nullptr;
    ULONG size = 0;
    ULONG data_off = 64;
    ULONG write_pos = 64;
    ULONG concurrency = 0;
    ULONG attr_flags = 0;
    ULONG worker_threads = 0;
    ULONG last_msg_id = 0;
    ULONG last_cb_id = 0;
    bool rundown = false;
    std::deque<AlpcClSlot> queued;
    std::unordered_map<uintptr_t, AlpcClSlot> active;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
    ~AlpcCompletionListObj() { pthread_mutex_destroy(&mu); }
};
struct AlpcClRef {
    AlpcCompletionListObj *p = nullptr;
    AlpcClRef() = default;
    explicit AlpcClRef(AlpcCompletionListObj *raw) : p(raw) {}
    AlpcClRef(const AlpcClRef &o) : p(o.p) { if (p) p->addref(); }
    AlpcClRef(AlpcClRef &&o) noexcept : p(o.p) { o.p = nullptr; }
    AlpcClRef &operator=(const AlpcClRef &o) {
        if (this != &o) {
            AlpcCompletionListObj *old = p;
            p = o.p;
            if (p) p->addref();
            if (old) old->release();
        }
        return *this;
    }
    AlpcClRef &operator=(AlpcClRef &&o) noexcept {
        if (this != &o) {
            if (p) p->release();
            p = o.p;
            o.p = nullptr;
        }
        return *this;
    }
    ~AlpcClRef() { if (p) p->release(); }
    AlpcCompletionListObj *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    bool operator==(const AlpcClRef &o) const { return p == o.p; }
};
pthread_mutex_t g_alpc_cl_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, AlpcClRef> g_alpc_cl_by_buf;
std::unordered_map<uintptr_t, AlpcClRef> g_alpc_cl_by_chan;

bool alpc_cl_range_overlaps(const AlpcCompletionListObj *cl, ULONG off, ULONG len)
{
    uint64_t start = off;
    uint64_t end = (uint64_t)off + (uint64_t)len;
    for (const auto &s : cl->queued) {
        uint64_t s_end = (uint64_t)s.offset + (uint64_t)s.total_len;
        if (start < s_end && end > (uint64_t)s.offset) return true;
    }
    for (const auto &kv : cl->active) {
        const auto &s = kv.second;
        uint64_t s_end = (uint64_t)s.offset + (uint64_t)s.total_len;
        if (start < s_end && end > (uint64_t)s.offset) return true;
    }
    return false;
}

NTSTATUS get_alpc_cl_port(HANDLE port_h, std::shared_ptr<tt_alpc::PortChannel> &ch)
{
    if (!port_h) return ST_INVALID_HANDLE_;
    DWORD granted = 0;
    NTSTATUS st = tt_alpc::get_port_chan(port_h, true, true, ch, &granted);
    if (st != ST_SUCCESS || !ch) return st ? st : ST_INVALID_HANDLE_;
    if (!tt_rights_all(granted, tt_alpc::PORT_CONNECT)) return (NTSTATUS)0xC0000022u /* STATUS_ACCESS_DENIED */;
    return ST_SUCCESS;
}

} // namespace

NTSTATUS tt_alpc_cl_register_channel(void *chan, void *buf, ULONG size,
                                     ULONG concurrency, ULONG attr_flags)
{
    constexpr NTSTATUS ST_CONFLICTING_ADDR_ = (NTSTATUS)0xC0000018u;
    if (!chan) return ST_INVALID_HANDLE_;
    if (!buf || size < 64u) return ST_INVALID_PARAMETER;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        if (g_alpc_cl_by_chan.count((uintptr_t)chan) ||
            g_alpc_cl_by_buf.count((uintptr_t)buf))
            return ST_CONFLICTING_ADDR_;
    }
    constexpr size_t cl_probe = sizeof(AlpcCompletionListObj) +
        (sizeof(AlpcClSlot) > 512u ? sizeof(AlpcClSlot) : 512u) + 32u * sizeof(void *);
    auto *raw_cl = tt::try_alloc_probe(cl_probe) ? new (std::nothrow) AlpcCompletionListObj() : nullptr;
    if (!raw_cl) return ST_NO_MEMORY;
    AlpcClRef cl(raw_cl);
    cl->chan = chan;
    cl->buffer = buf;
    cl->size = size;
    cl->data_off = size >= 256u ? 128u : 64u;
    cl->write_pos = cl->data_off;
    cl->concurrency = concurrency;
    cl->attr_flags = attr_flags;

    ALPC_COMPLETION_LIST_HEADER_ hdr{};
    hdr.StartMagic = 0x5454414C5043434Cull;
    hdr.TotalSize = size;
    hdr.ListOffset = sizeof(ALPC_COMPLETION_LIST_HEADER_);
    hdr.ListSize = cl->data_off - hdr.ListOffset;
    hdr.BitmapOffset = hdr.ListOffset;
    hdr.BitmapSize = 0;
    hdr.DataOffset = cl->data_off;
    hdr.DataSize = size - cl->data_off;
    hdr.AttributeFlags = attr_flags;
    hdr.AttributeSize = sizeof(ALPC_MSG_ATTR_HDR_);
    if (!tt_poke_copy(buf, &hdr, sizeof(hdr))) return ST_ACCESS_VIOLATION;

    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        if (g_alpc_cl_by_chan.count((uintptr_t)chan) ||
            g_alpc_cl_by_buf.count((uintptr_t)buf))
            return ST_CONFLICTING_ADDR_;
        size_t b1 = 0, b2 = 0, tot = 0;
        if (!tt::hash_insert_probe_bytes(g_alpc_cl_by_chan, &b1) ||
            !tt::hash_insert_probe_bytes(g_alpc_cl_by_buf, &b2) ||
            __builtin_add_overflow(b1, b2, &tot) ||
            !tt::try_alloc_probe(tot))
            return ST_NO_MEMORY;
        g_alpc_cl_by_chan.emplace((uintptr_t)chan, cl);
        g_alpc_cl_by_buf.emplace((uintptr_t)buf, cl);
    }
    return ST_SUCCESS;
}

NTSTATUS tt_alpc_cl_unregister_channel(void *chan)
{
    if (!chan) return ST_INVALID_HANDLE_;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto cit = g_alpc_cl_by_chan.find((uintptr_t)chan);
        if (cit != g_alpc_cl_by_chan.end()) {
            cl = cit->second;
            g_alpc_cl_by_chan.erase(cit);
        }
        if (cl) {
            auto bit = g_alpc_cl_by_buf.find((uintptr_t)cl->buffer);
            if (bit != g_alpc_cl_by_buf.end() && bit->second == cl)
                g_alpc_cl_by_buf.erase(bit);
        }
    }
    return cl ? ST_SUCCESS : ST_NOT_FOUND_;
}

NTSTATUS tt_alpc_cl_rundown_channel(void *chan)
{
    if (!chan) return ST_INVALID_HANDLE_;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto it = g_alpc_cl_by_chan.find((uintptr_t)chan);
        if (it != g_alpc_cl_by_chan.end()) cl = it->second;
    }
    if (!cl) return ST_NOT_FOUND_;
    tt::SysvScopedLock lk(cl->mu);
    cl->rundown = true;
    return ST_SUCCESS;
}

NTSTATUS tt_alpc_cl_adjust_concurrency_channel(void *chan, ULONG count)
{
    if (!chan) return ST_INVALID_HANDLE_;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto it = g_alpc_cl_by_chan.find((uintptr_t)chan);
        if (it != g_alpc_cl_by_chan.end()) cl = it->second;
    }
    if (!cl) return ST_NOT_FOUND_;
    tt::SysvScopedLock lk(cl->mu);
    cl->concurrency = count;
    return ST_SUCCESS;
}

void tt_alpc_cl_detach_channel(void *chan)
{
    if (!chan) return;
    tt_alpc_cl_unregister_channel(chan);
}

bool tt_alpc_cl_enqueue(void *chan, const void *hdr, size_t hdr_sz, const BYTE *payload, size_t payload_sz, ULONG msg_id)
{
    if (!chan || !hdr || !hdr_sz) return false;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto it = g_alpc_cl_by_chan.find((uintptr_t)chan);
        if (it == g_alpc_cl_by_chan.end()) return false;
        cl = it->second;
    }
    size_t msg_bytes = 0, raw_slot = 0;
    constexpr size_t attr_pad = 16u;
    if (!tt::checked_add(hdr_sz, payload_sz, &msg_bytes) ||
        !tt::checked_add(attr_pad, msg_bytes, &raw_slot))
        return false;
    size_t slot_len = (raw_slot + 15u) & ~(size_t)15u;
    if (slot_len < raw_slot || slot_len > UINT32_MAX) return false;

    tt::SysvScopedLock lk(cl->mu);
    if (cl->rundown || slot_len > (size_t)(cl->size - cl->data_off)) return false;
    ULONG slen = (ULONG)slot_len;
    ULONG off = cl->write_pos;
    if (off > cl->size || slen > cl->size - off || alpc_cl_range_overlaps(cl.p, off, slen)) {
        off = cl->data_off;
        if (off > cl->size || slen > cl->size - off || alpc_cl_range_overlaps(cl.p, off, slen))
            return false;
    }
    if (!tt::try_deque_push_ok(cl->queued)) return false;
    BYTE *base = (BYTE *)cl->buffer + off;
    ALPC_MSG_ATTR_HDR_ attr{ cl->attr_flags, 0 };
    if (!tt_poke_copy(base, &attr, sizeof(attr))) return false;
    if (!tt_poke_copy(base + attr_pad, hdr, hdr_sz)) return false;
    if (payload_sz && payload && !tt_poke_copy(base + attr_pad + hdr_sz, payload, payload_sz)) return false;

    AlpcClSlot s{};
    s.offset = off;
    s.total_len = slen;
    s.attr_ptr = (uintptr_t)base;
    s.msg_ptr = (uintptr_t)(base + attr_pad);
    s.msg_id = msg_id;
    cl->queued.push_back(s);
    uint64_t next_pos = (uint64_t)off + (uint64_t)slen;
    cl->write_pos = (next_pos >= cl->size) ? cl->data_off : (ULONG)next_pos;
    return true;
}

static WINAPI SIZE_T tt_AlpcMaxAllowedMessageLength(void)
{
#if TT_64
    return 0xFFFFu;
#else
    return 0xFFEFu; /* WoW64: 0xFFFF - (sizeof(PORT_MESSAGE64) - sizeof(PORT_MESSAGE32)) */
#endif
}

static WINAPI NTSTATUS tt_AlpcRegisterCompletionList(HANDLE port, void *buf, ULONG size,
                                                     ULONG concurrency, ULONG attr_flags)
{
    NTSTATUS pst = 0;
    if (!buf || size < 64u) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(buf, size, &pst)) return pst;
    std::shared_ptr<tt_alpc::PortChannel> ch;
    if (NTSTATUS st = get_alpc_cl_port(port, ch)) return st;
    NTSTATUS st = tt_alpc_cl_register_channel(ch.get(), buf, size, concurrency, attr_flags);
    if (st == ST_SUCCESS) {
        tt::SysvScopedLock l(ch->mu);
        if (ch->has_completion_list) {
            l.unlock();
            tt_alpc_cl_unregister_channel(ch.get());
            return ST_INVALID_PARAMETER;
        }
        ch->has_completion_list = true;
        ch->concurrency_count = concurrency;
    }
    return st;
}

static WINAPI NTSTATUS tt_AlpcUnregisterCompletionList(HANDLE port)
{
    std::shared_ptr<tt_alpc::PortChannel> ch;
    if (NTSTATUS st = get_alpc_cl_port(port, ch)) return st;
    tt::SysvScopedLock l(ch->mu);
    ch->has_completion_list = false;
    return tt_alpc_cl_unregister_channel(ch.get());
}

static WINAPI NTSTATUS tt_AlpcRundownCompletionList(HANDLE port)
{
    std::shared_ptr<tt_alpc::PortChannel> ch;
    if (NTSTATUS st = get_alpc_cl_port(port, ch)) return st;
    return tt_alpc_cl_rundown_channel(ch.get());
}

static WINAPI NTSTATUS tt_AlpcAdjustCompletionListConcurrencyCount(HANDLE port, ULONG count)
{
    std::shared_ptr<tt_alpc::PortChannel> ch;
    if (NTSTATUS st = get_alpc_cl_port(port, ch)) return st;
    tt::SysvScopedLock l(ch->mu);
    NTSTATUS st = tt_alpc_cl_adjust_concurrency_channel(ch.get(), count);
    if (st == ST_SUCCESS) ch->concurrency_count = count;
    return st;
}

static WINAPI NTSTATUS tt_AlpcRegisterCompletionListWorkerThread(void *cl_buf)
{
    if (!cl_buf) return ST_INVALID_PARAMETER;
    AlpcClRef cl;
    pthread_mutex_lock(&g_alpc_cl_mu);
    auto it = g_alpc_cl_by_buf.find((uintptr_t)cl_buf);
    if (it != g_alpc_cl_by_buf.end()) cl = it->second;
    pthread_mutex_unlock(&g_alpc_cl_mu);
    if (cl) {
        pthread_mutex_lock(&cl->mu);
        cl->worker_threads++;
        pthread_mutex_unlock(&cl->mu);
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_AlpcUnregisterCompletionListWorkerThread(void *cl_buf)
{
    if (!cl_buf) return ST_INVALID_PARAMETER;
    AlpcClRef cl;
    pthread_mutex_lock(&g_alpc_cl_mu);
    auto it = g_alpc_cl_by_buf.find((uintptr_t)cl_buf);
    if (it != g_alpc_cl_by_buf.end()) cl = it->second;
    pthread_mutex_unlock(&g_alpc_cl_mu);
    if (cl) {
        pthread_mutex_lock(&cl->mu);
        if (cl->worker_threads) cl->worker_threads--;
        pthread_mutex_unlock(&cl->mu);
    }
    return ST_SUCCESS;
}

static WINAPI ULONG tt_AlpcGetCompletionListLastMessageInformation(void *cl_buf, ULONG *last_msg, ULONG *last_cb)
{
    NTSTATUS pst = 0;
    if (last_msg && !tt_probe_write_range(last_msg, sizeof *last_msg, &pst)) return 0u;
    if (last_cb && !tt_probe_write_range(last_cb, sizeof *last_cb, &pst)) return 0u;
    if (last_msg) *last_msg = 0;
    if (last_cb) *last_cb = 0;
    if (!cl_buf) return 0u;
    AlpcClRef cl;
    pthread_mutex_lock(&g_alpc_cl_mu);
    auto it = g_alpc_cl_by_buf.find((uintptr_t)cl_buf);
    if (it != g_alpc_cl_by_buf.end()) cl = it->second;
    pthread_mutex_unlock(&g_alpc_cl_mu);
    if (!cl) return 0u;
    pthread_mutex_lock(&cl->mu);
    ULONG lm = cl->last_msg_id;
    ULONG lc = cl->last_cb_id;
    pthread_mutex_unlock(&cl->mu);
    if (last_msg) *last_msg = lm;
    if (last_cb) *last_cb = lc;
    return lm; /* Win11 26100: returns monotonically incrementing ULONG message counter */
}

static WINAPI ULONG tt_AlpcGetOutstandingCompletionListMessageCount(void *cl_buf)
{
    if (!cl_buf) return 0;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto it = g_alpc_cl_by_buf.find((uintptr_t)cl_buf);
        if (it != g_alpc_cl_by_buf.end()) cl = it->second;
    }
    if (!cl) return 0;
    tt::SysvScopedLock lk(cl->mu);
    size_t total = cl->queued.size() + cl->active.size();
    return total > UINT32_MAX ? UINT32_MAX : (ULONG)total;
}

static WINAPI void *tt_AlpcGetMessageFromCompletionList(void *cl_buf, void **msg_attrs)
{
    NTSTATUS pst = 0;
    bool attrs_ok = msg_attrs && tt_probe_write_range(msg_attrs, sizeof *msg_attrs, &pst);
    if (attrs_ok) *msg_attrs = nullptr;
    if (!cl_buf) return nullptr;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto it = g_alpc_cl_by_buf.find((uintptr_t)cl_buf);
        if (it != g_alpc_cl_by_buf.end()) cl = it->second;
    }
    if (!cl) return nullptr;
    AlpcClSlot s{};
    {
        tt::SysvScopedLock lk(cl->mu);
        if (cl->queued.empty()) return nullptr;
        s = cl->queued.front();
        if (cl->active.find(s.msg_ptr) == cl->active.end() &&
            !tt::try_hash_insert_probe(cl->active))
            return nullptr;
        cl->queued.pop_front();
        cl->active[s.msg_ptr] = s;
        cl->last_msg_id = s.msg_id;
        cl->last_cb_id++;
    }
    if (attrs_ok) {
        void *ap = (void *)s.attr_ptr;
        tt_poke_copy(msg_attrs, &ap, sizeof ap);
    }
    return (void *)s.msg_ptr;
}

static WINAPI void tt_AlpcFreeCompletionListMessage(void *cl_buf, void *msg)
{
    if (!cl_buf || !msg) return;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto it = g_alpc_cl_by_buf.find((uintptr_t)cl_buf);
        if (it != g_alpc_cl_by_buf.end()) cl = it->second;
    }
    if (!cl) return;
    tt::SysvScopedLock lk(cl->mu);
    cl->active.erase((uintptr_t)msg);
    if (cl->queued.empty() && cl->active.empty()) cl->write_pos = cl->data_off;
}

static WINAPI void *tt_AlpcGetCompletionListMessageAttributes(void *cl_buf, void *msg)
{
    if (!cl_buf || !msg) return nullptr;
    AlpcClRef cl;
    {
        tt::SysvScopedLock l(g_alpc_cl_mu);
        auto it = g_alpc_cl_by_buf.find((uintptr_t)cl_buf);
        if (it != g_alpc_cl_by_buf.end()) cl = it->second;
    }
    if (!cl) return nullptr;
    tt::SysvScopedLock lk(cl->mu);
    auto it = cl->active.find((uintptr_t)msg);
    if (it != cl->active.end()) return (void *)it->second.attr_ptr;
    for (const auto &s : cl->queued) {
        if (s.msg_ptr == (uintptr_t)msg) return (void *)s.attr_ptr;
    }
    return nullptr;
}

/* ================================================================== Tp* (28) */

namespace {

struct TpExtObj {
    int kind = 0; /* 1=alpc, 2=job */
    HANDLE handle = nullptr;
    void *callback = nullptr;
    void *context = nullptr;
    bool cl_registered = false;
};
pthread_mutex_t g_tp_ext_mu = PTHREAD_MUTEX_INITIALIZER;
uintptr_t g_tp_ext_next_id = 0x7A000002u;
std::unordered_map<uintptr_t, std::unique_ptr<TpExtObj>> g_tp_ext_map;

ULONG g_tp_default_max_threads = 500;
SIZE_T g_tp_default_stack_reserve = 0;
SIZE_T g_tp_default_stack_commit = 0;
void *g_tp_dbg_log_routine = nullptr;

} // namespace

extern void tt_wob_ticket_set(ULONG64 v);

static WINAPI NTSTATUS tt_TpAllocAlpcCompletionEx(void **out, HANDLE port, void *cb, void *ctx, void *env)
{
    (void)env;
    NTSTATUS pst = 0;
    if (!out || !cb) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    if (!tt_poke(out, (void *)nullptr)) return ST_ACCESS_VIOLATION;
    if (!port) return ST_INVALID_HANDLE_;
    std::unique_ptr<TpExtObj> o(new (std::nothrow) TpExtObj());
    if (!o) return ST_NO_MEMORY;
    o->kind = 1;
    o->handle = port;
    o->callback = cb;
    o->context = ctx;
    uintptr_t id = 0;
    pthread_mutex_lock(&g_tp_ext_mu);
    if (tt::try_hash_insert_probe(g_tp_ext_map)) {
        id = (g_tp_ext_next_id += 4u) | 2u;
        g_tp_ext_map.emplace(id, std::move(o));
    }
    pthread_mutex_unlock(&g_tp_ext_mu);
    if (!id) return ST_NO_MEMORY;
    if (!tt_poke(out, (void *)id)) {
        std::unique_ptr<TpExtObj> dropped;
        pthread_mutex_lock(&g_tp_ext_mu);
        auto it = g_tp_ext_map.find(id);
        if (it != g_tp_ext_map.end()) { dropped = std::move(it->second); g_tp_ext_map.erase(it); }
        pthread_mutex_unlock(&g_tp_ext_mu);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_TpAllocAlpcCompletion(void **out, HANDLE port, void *cb, void *ctx, void *env)
{
    return tt_TpAllocAlpcCompletionEx(out, port, cb, ctx, env);
}

static WINAPI void tt_TpReleaseAlpcCompletion(void *alpc)
{
    if (!alpc) return;
    std::unique_ptr<TpExtObj> o;
    pthread_mutex_lock(&g_tp_ext_mu);
    auto it = g_tp_ext_map.find((uintptr_t)alpc);
    if (it != g_tp_ext_map.end() && it->second->kind == 1) { o = std::move(it->second); g_tp_ext_map.erase(it); }
    pthread_mutex_unlock(&g_tp_ext_mu);
}

static WINAPI void tt_TpWaitForAlpcCompletion(void *alpc) { (void)alpc; }

static WINAPI void tt_TpAlpcRegisterCompletionList(void *alpc)
{
    if (!alpc) return;
    pthread_mutex_lock(&g_tp_ext_mu);
    auto it = g_tp_ext_map.find((uintptr_t)alpc);
    if (it != g_tp_ext_map.end() && it->second->kind == 1) it->second->cl_registered = true;
    pthread_mutex_unlock(&g_tp_ext_mu);
}

static WINAPI void tt_TpAlpcUnregisterCompletionList(void *alpc)
{
    if (!alpc) return;
    pthread_mutex_lock(&g_tp_ext_mu);
    auto it = g_tp_ext_map.find((uintptr_t)alpc);
    if (it != g_tp_ext_map.end() && it->second->kind == 1) it->second->cl_registered = false;
    pthread_mutex_unlock(&g_tp_ext_mu);
}

static WINAPI NTSTATUS tt_TpAllocJobNotification(void **out, HANDLE job, void *cb, void *ctx, void *env)
{
    (void)env;
    NTSTATUS pst = 0;
    if (!out || !cb) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    if (!tt_poke(out, (void *)nullptr)) return ST_ACCESS_VIOLATION;
    if (!job) return ST_INVALID_HANDLE_;
    std::unique_ptr<TpExtObj> o(new (std::nothrow) TpExtObj());
    if (!o) return ST_NO_MEMORY;
    o->kind = 2;
    o->handle = job;
    o->callback = cb;
    o->context = ctx;
    uintptr_t id = 0;
    pthread_mutex_lock(&g_tp_ext_mu);
    if (tt::try_hash_insert_probe(g_tp_ext_map)) {
        id = (g_tp_ext_next_id += 4u) | 2u;
        g_tp_ext_map.emplace(id, std::move(o));
    }
    pthread_mutex_unlock(&g_tp_ext_mu);
    if (!id) return ST_NO_MEMORY;
    if (!tt_poke(out, (void *)id)) {
        std::unique_ptr<TpExtObj> dropped;
        pthread_mutex_lock(&g_tp_ext_mu);
        auto it = g_tp_ext_map.find(id);
        if (it != g_tp_ext_map.end()) { dropped = std::move(it->second); g_tp_ext_map.erase(it); }
        pthread_mutex_unlock(&g_tp_ext_mu);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI void tt_TpReleaseJobNotification(void *job_notif)
{
    if (!job_notif) return;
    std::unique_ptr<TpExtObj> o;
    pthread_mutex_lock(&g_tp_ext_mu);
    auto it = g_tp_ext_map.find((uintptr_t)job_notif);
    if (it != g_tp_ext_map.end() && it->second->kind == 2) { o = std::move(it->second); g_tp_ext_map.erase(it); }
    pthread_mutex_unlock(&g_tp_ext_mu);
}

static WINAPI void tt_TpWaitForJobNotification(void *job_notif) { (void)job_notif; }

static WINAPI void tt_TpCallbackDetectedUnrecoverableError(void *inst) { (void)inst; }
static WINAPI void tt_TpCallbackIndependent(void *inst) { (void)inst; }
static WINAPI NTSTATUS tt_TpCallbackSendAlpcMessageOnCompletion(void *inst, HANDLE port, ULONG flags, void *msg)
{
    (void)inst;
    NTSTATUS pst = 0;
    if (!port) return ST_INVALID_HANDLE_;
    if (!msg) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(msg, 24u, &pst)) return pst;
    API(pSWR, "ntdll", NtAlpcSendWaitReceivePort,
        NTSTATUS (WINAPI *NtAlpcSendWaitReceivePort_t)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, const int64_t *));
    if (!pSWR) return ST_INVALID_PARAMETER;
    return pSWR(port, flags, msg, nullptr, nullptr, nullptr, nullptr, nullptr);
}
static WINAPI NTSTATUS tt_TpCallbackSendPendingAlpcMessage(void *inst) { (void)inst; return ST_SUCCESS; }
static WINAPI void *tt_TpCaptureCaller(ULONG type) { (void)type; return __builtin_return_address(0); }
extern void tt_tp_check_terminate(HANDLE thr);   /* process_thread.cpp */
static WINAPI void tt_TpCheckTerminateWorker(HANDLE thr) { tt_tp_check_terminate(thr); }
static WINAPI void tt_TpDbgDumpHeapUsage(void *ctx, ULONG flags, void *reserved) { (void)ctx; (void)flags; (void)reserved; }
static WINAPI void tt_TpDbgSetLogRoutine(void *fn)
{
    pthread_mutex_lock(&g_tp_ext_mu);
    g_tp_dbg_log_routine = fn;
    pthread_mutex_unlock(&g_tp_ext_mu);
}
static WINAPI void tt_TpDisablePoolCallbackChecks(void *pool) { (void)pool; }

static WINAPI void tt_TpSetDefaultPoolMaxThreads(ULONG max_threads)
{
    pthread_mutex_lock(&g_tp_ext_mu);
    g_tp_default_max_threads = max_threads ? max_threads : 1u;
    pthread_mutex_unlock(&g_tp_ext_mu);
}

static WINAPI NTSTATUS tt_TpSetDefaultPoolStackInformation(const void *stack_info)
{
    NTSTATUS pst = 0;
    if (!stack_info) return ST_INVALID_PARAMETER;
    SIZE_T pair[2] = {};
    if (!tt_probe_read_range(stack_info, sizeof pair, &pst)) return pst;
    if (!tt_peek_copy(pair, stack_info, sizeof pair)) return ST_ACCESS_VIOLATION;
    pthread_mutex_lock(&g_tp_ext_mu);
    g_tp_default_stack_reserve = pair[0];
    g_tp_default_stack_commit = pair[1];
    pthread_mutex_unlock(&g_tp_ext_mu);
    return ST_SUCCESS;
}

static WINAPI void tt_TpSetPoolMaxThreadsSoftLimit(void *pool, ULONG limit) { (void)pool; (void)limit; }
static WINAPI NTSTATUS tt_TpSetPoolThreadBasePriority(void *pool, ULONG prio) { (void)pool; (void)prio; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_TpSetPoolThreadCpuSets(void *pool, const ULONG *cpu_sets, ULONG count)
{
    (void)pool;
    NTSTATUS pst = 0;
    size_t bytes = 0;
    if (count && (!cpu_sets || !tt::checked_mul((size_t)count, sizeof(ULONG), &bytes) ||
                  !tt_probe_read_range(cpu_sets, bytes, &pst)))
        return pst ? pst : ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}
static WINAPI void tt_TpSetPoolWorkerThreadIdleTimeout(void *pool, ULONG64 timeout) { (void)pool; (void)timeout; }
extern ULONG tt_tp_timer_outstanding_callbacks(void *timer);
static WINAPI ULONG tt_TpTimerOutstandingCallbackCount(void *timer)
{
    return tt_tp_timer_outstanding_callbacks(timer);
}
static WINAPI void tt_TpTrimPools(void) {}
static WINAPI NTSTATUS tt_TpWorkOnBehalfSetTicket(void *inst, const ULONG64 *ticket)
{
    (void)inst;
    NTSTATUS pst = 0;
    if (!ticket) return ST_INVALID_PARAMETER;
    ULONG64 v = 0;
    if (!tt_probe_read_val(ticket, &v, &pst)) return pst;
    tt_wob_ticket_set(v);
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_TpWorkOnBehalfClearTicket(void *inst)
{
    (void)inst;
    tt_wob_ticket_set(0);
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", ntdll_trace_ext,
    TT_X(DbgQueryDebugFilterState), TT_X(DbgSetDebugFilterState), TT_X(DbgPrintReturnControlC),
    TT_X(RtlUnhandledExceptionFilter), TT_X(RtlUnhandledExceptionFilter2), TT_X(RtlCaptureStackContext),
    TT_X(RtlAssert2), TT_X(RtlApplicationVerifierStop), TT_X(RtlDebugPrintTimes),
    TT_X(RtlInitializeStackTraceDataBase), TT_X(RtlLogStackBackTrace), TT_X(RtlQueryProcessBackTraceInformation),
    TT_X(RtlTraceDatabaseCreate), TT_X(RtlTraceDatabaseDestroy), TT_X(RtlTraceDatabaseAdd),
    TT_X(RtlTraceDatabaseFind), TT_X(RtlTraceDatabaseEnumerate), TT_X(RtlTraceDatabaseLock),
    TT_X(RtlTraceDatabaseUnlock), TT_X(RtlTraceDatabaseValidate),
    /* Etw / EvtInt (21) */
    TT_X(EtwCheckCoverage), TT_X(EtwCreateTraceInstanceId), TT_X(EtwDeliverDataBlock),
    TT_X(EtwEnumerateProcessRegGuids), TT_X(EtwEventWriteEndScenario), TT_X(EtwEventWriteFull),
    TT_X(EtwEventWriteNoRegistration), TT_X(EtwEventWriteStartScenario), TT_X(EtwNotificationRegister),
    TT_X(EtwNotificationUnregister), TT_X(EtwProcessPrivateLoggerRequest), TT_X(EtwRegisterSecurityProvider),
    TT_X(EtwReplyNotification), TT_X(EtwSendNotification), TT_X(EtwSetMark),
    TT_X(EtwTraceEventInstance), TT_X(EtwWriteUMSecurityEvent), TT_X(EtwpCreateEtwThread),
    TT_X(EtwpGetCpuSpeed), TT_X(EvtIntReportAuthzEventAndSourceAsync), TT_X(EvtIntReportEventAndSourceAsync),
    /* Alpc (12) */
    TT_X(AlpcAdjustCompletionListConcurrencyCount), TT_X(AlpcFreeCompletionListMessage),
    TT_X(AlpcGetCompletionListLastMessageInformation), TT_X(AlpcGetCompletionListMessageAttributes),
    TT_X(AlpcGetMessageFromCompletionList), TT_X(AlpcGetOutstandingCompletionListMessageCount),
    TT_X(AlpcMaxAllowedMessageLength), TT_X(AlpcRegisterCompletionList),
    TT_X(AlpcRegisterCompletionListWorkerThread), TT_X(AlpcRundownCompletionList),
    TT_X(AlpcUnregisterCompletionList), TT_X(AlpcUnregisterCompletionListWorkerThread),
    /* Tp (28) */
    TT_X(TpAllocAlpcCompletion), TT_X(TpAllocAlpcCompletionEx), TT_X(TpAllocJobNotification),
    TT_X(TpAlpcRegisterCompletionList), TT_X(TpAlpcUnregisterCompletionList),
    TT_X(TpCallbackDetectedUnrecoverableError), TT_X(TpCallbackIndependent),
    TT_X(TpCallbackSendAlpcMessageOnCompletion), TT_X(TpCallbackSendPendingAlpcMessage),
    TT_X(TpCaptureCaller), TT_X(TpCheckTerminateWorker), TT_X(TpDbgDumpHeapUsage),
    TT_X(TpDbgSetLogRoutine), TT_X(TpDisablePoolCallbackChecks), TT_X(TpReleaseAlpcCompletion),
    TT_X(TpReleaseJobNotification), TT_X(TpSetDefaultPoolMaxThreads), TT_X(TpSetDefaultPoolStackInformation),
    TT_X(TpSetPoolMaxThreadsSoftLimit), TT_X(TpSetPoolThreadBasePriority), TT_X(TpSetPoolThreadCpuSets),
    TT_X(TpSetPoolWorkerThreadIdleTimeout), TT_X(TpTimerOutstandingCallbackCount), TT_X(TpTrimPools),
    TT_X(TpWaitForAlpcCompletion), TT_X(TpWaitForJobNotification),
    TT_X(TpWorkOnBehalfClearTicket), TT_X(TpWorkOnBehalfSetTicket))
