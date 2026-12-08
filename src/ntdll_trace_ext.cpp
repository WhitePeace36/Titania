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
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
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
    if (!src) {
        snprintf(dst, cap, "%s", fallback);
        return;
    }
    size_t n = 0;
    if (!tt_safe_strnlen(src, 1, cap - 1, &n)) {
        snprintf(dst, cap, "<bad-ptr>");
        return;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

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
static_assert(offsetof(RTL_DEBUG_INFO_, BackTraces) == (TT_64 ? 0x68 : 0x34), "RTL_DEBUG_INFORMATION.BackTraces");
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
    if (max_frames > 64) max_frames = 64;
    size_t entries_bytes = 0, total_bytes = 0;
    if (__builtin_mul_overflow((size_t)max_frames, sizeof(RTL_STACK_CONTEXT_ENTRY_), &entries_bytes) ||
        __builtin_add_overflow(offsetof(RTL_STACK_CONTEXT_, Entry), entries_bytes, &total_bytes)) return 0;
    if (!tt_probe_write_range(ctx, total_bytes, &pst)) return 0;

    void *bt[64] = {};
    USHORT captured = capture_pe_caller_bt(__builtin_frame_address(0), max_frames, bt);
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
    char a_buf[128], f_buf[128], m_buf[128];
    safe_copy_cstr(failed_assertion, a_buf, sizeof(a_buf), "(null)");
    safe_copy_cstr(file_name, f_buf, sizeof(f_buf), "(null)");
    safe_copy_cstr(message, m_buf, sizeof(m_buf), "");
    TT_TRACE("RtlAssert2: %s at %s:%lu (%s) flags=%#lx\n", a_buf, f_buf, (unsigned long)line_number, m_buf, (unsigned long)flags);
}

static WINAPI void tt_RtlApplicationVerifierStop(
    ULONG_PTR code, const char *message,
    ULONG_PTR p1, const char *d1,
    ULONG_PTR p2, const char *d2,
    ULONG_PTR p3, const char *d3,
    ULONG_PTR p4, const char *d4)
{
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
    if (tt_peb && *(volatile uint8_t *)(tt_peb + PEB_BeingDebugged)) {
        ULONG_PTR args[5] = { code, p1, p2, p3, p4 };
        tt_RaiseException(0xC0000421u /* STATUS_VERIFIER_STOP */, 0, 5, args);
    }
}

static WINAPI BOOLEAN tt_RtlDebugPrintTimes(void)
{
    struct rusage ru = {};
    if (getrusage(RUSAGE_SELF, &ru) == 0 && tt_debug) {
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

    tt::ScopedLock l(g_stdb.lock);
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
        tt::ScopedLock l(g_stdb.lock);
        committed = g_stdb.committed;
        reserved = g_stdb.reserved;
        lookups = g_stdb.lookups;
        snap = g_stdb.records;
    }

    SIZE_T need = offsetof(RTL_PROCESS_BACKTRACES_, BackTraces);
    SIZE_T arr_sz = 0;
    if (__builtin_mul_overflow((SIZE_T)snap.size(), sizeof(RTL_PROCESS_BACKTRACE_INFORMATION_), &arr_sz) ||
        __builtin_add_overflow(need, arr_sz, &need))
        return ST_NO_MEMORY;

    NTSTATUS alloc_err = ST_NO_MEMORY;
    RTL_PROCESS_BACKTRACES_ *out = (RTL_PROCESS_BACKTRACES_ *)dbg_buf_alloc(buf, need, &alloc_err);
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
constexpr ULONG kMaxTraceCount = 65536u;
constexpr ULONG kMaxTraceBuckets = 1u << 20;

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
    pthread_mutex_t Lock;
    pthread_t LockOwner;
    ULONG LockDepth;
    RTL_TRACE_BLOCK_ **Buckets;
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

bool valid_trace_db(RTL_TRACE_DATABASE_ *db)
{
    NTSTATUS pst = 0;
    if (!db || !tt_probe_read_range(db, sizeof(*db), &pst)) return false;
    return __atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) == kTraceDbMagic && db->NoOfBuckets > 0 && db->Buckets != nullptr;
}

ULONG compute_trace_hash(RTL_TRACE_DATABASE_ *db, ULONG count, void **trace)
{
    if (db->HashFunction) {
        tt::AppCall app;
        return db->HashFunction(count, trace);
    }
    return default_trace_hash(count, trace);
}

} // namespace

static WINAPI RTL_TRACE_DATABASE_ *tt_RtlTraceDatabaseCreate(ULONG buckets, SIZE_T max_size, ULONG flags, ULONG tag, RTL_TRACE_HASH_FN hash_fn)
{
    if (buckets == 0 || buckets > kMaxTraceBuckets) return nullptr;
    size_t bucket_bytes = 0;
    if (__builtin_mul_overflow((size_t)buckets, sizeof(RTL_TRACE_BLOCK_ *), &bucket_bytes)) return nullptr;
    size_t init_bytes = 0;
    if (__builtin_add_overflow(sizeof(RTL_TRACE_DATABASE_), bucket_bytes, &init_bytes)) return nullptr;
    if (max_size && max_size < init_bytes) return nullptr;

    RTL_TRACE_DATABASE_ *db = (RTL_TRACE_DATABASE_ *)calloc(1, sizeof(RTL_TRACE_DATABASE_));
    if (!db) return nullptr;
    db->Buckets = (RTL_TRACE_BLOCK_ **)calloc(buckets, sizeof(RTL_TRACE_BLOCK_ *));
    if (!db->Buckets) {
        free(db);
        return nullptr;
    }

    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    if (pthread_mutex_init(&db->Lock, &attr) != 0) {
        pthread_mutexattr_destroy(&attr);
        free(db->Buckets);
        free(db);
        return nullptr;
    }
    pthread_mutexattr_destroy(&attr);

    db->Flags = flags;
    db->Tag = tag;
    db->NoOfBuckets = buckets;
    db->MaximumSize = max_size;
    db->CurrentSize = init_bytes;
    db->NoOfTraces = 0;
    db->HashFunction = hash_fn;
    db->LockOwner = 0;
    db->LockDepth = 0;
    __atomic_store_n(&db->Magic, kTraceDbMagic, __ATOMIC_RELEASE);
    return db;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseDestroy(RTL_TRACE_DATABASE_ *db)
{
    if (!valid_trace_db(db)) return FALSE;
    pthread_mutex_lock(&db->Lock);
    if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    __atomic_store_n(&db->Magic, 0u, __ATOMIC_RELEASE);
    for (ULONG i = 0; i < db->NoOfBuckets; i++) {
        RTL_TRACE_BLOCK_ *b = db->Buckets[i];
        while (b) {
            RTL_TRACE_BLOCK_ *nxt = b->Next;
            b->Magic = 0;
            free(b);
            b = nxt;
        }
        db->Buckets[i] = nullptr;
    }
    free(db->Buckets);
    db->Buckets = nullptr;
    pthread_mutex_unlock(&db->Lock);
    pthread_mutex_destroy(&db->Lock);
    free(db);
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseAdd(RTL_TRACE_DATABASE_ *db, ULONG count, void **trace, RTL_TRACE_BLOCK_ **out_block)
{
    NTSTATUS pst = 0;
    if (!valid_trace_db(db)) return FALSE;
    if (count == 0 || count > kMaxTraceCount) return FALSE;
    size_t trace_bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(void *), &trace_bytes)) return FALSE;
    if (!trace || !tt_probe_read_range(trace, trace_bytes, &pst)) return FALSE;
    if (out_block && !tt_probe_write_range(out_block, sizeof(*out_block), &pst)) return FALSE;

    /* Copy trace before computing hash / acquiring lock to avoid TOCTOU or lock-held AppCall */
    std::vector<void *> local_trace(count);
    memcpy(local_trace.data(), trace, trace_bytes);
    ULONG h = compute_trace_hash(db, count, local_trace.data());

    pthread_mutex_lock(&db->Lock);
    if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    ULONG bidx = h % db->NoOfBuckets;
    for (RTL_TRACE_BLOCK_ *b = db->Buckets[bidx]; b; b = b->Next) {
        if (b->Size == count && memcmp(b->Trace, local_trace.data(), trace_bytes) == 0) {
            b->Count++;
            if (out_block) *out_block = b;
            pthread_mutex_unlock(&db->Lock);
            return TRUE;
        }
    }

    size_t alloc_sz = 0;
    if (__builtin_add_overflow(sizeof(RTL_TRACE_BLOCK_), trace_bytes, &alloc_sz)) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    if (db->MaximumSize && (alloc_sz > db->MaximumSize || db->CurrentSize > db->MaximumSize - alloc_sz)) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }

    RTL_TRACE_BLOCK_ *blk = (RTL_TRACE_BLOCK_ *)calloc(1, alloc_sz);
    if (!blk) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    blk->Magic = kTraceBlockMagic;
    blk->Count = 1;
    blk->Size = count;
    blk->Trace = (void **)(blk + 1);
    memcpy(blk->Trace, local_trace.data(), trace_bytes);
    blk->Next = db->Buckets[bidx];
    db->Buckets[bidx] = blk;
    db->NoOfTraces++;
    db->CurrentSize += alloc_sz;
    if (out_block) *out_block = blk;
    pthread_mutex_unlock(&db->Lock);
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseFind(RTL_TRACE_DATABASE_ *db, ULONG count, void **trace, RTL_TRACE_BLOCK_ **out_block)
{
    NTSTATUS pst = 0;
    if (!valid_trace_db(db)) return FALSE;
    if (count == 0 || count > kMaxTraceCount) return FALSE;
    size_t trace_bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(void *), &trace_bytes)) return FALSE;
    if (!trace || !tt_probe_read_range(trace, trace_bytes, &pst)) return FALSE;
    if (out_block && !tt_probe_write_range(out_block, sizeof(*out_block), &pst)) return FALSE;

    std::vector<void *> local_trace(count);
    memcpy(local_trace.data(), trace, trace_bytes);
    ULONG h = compute_trace_hash(db, count, local_trace.data());

    pthread_mutex_lock(&db->Lock);
    if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    ULONG bidx = h % db->NoOfBuckets;
    for (RTL_TRACE_BLOCK_ *b = db->Buckets[bidx]; b; b = b->Next) {
        if (b->Size == count && memcmp(b->Trace, local_trace.data(), trace_bytes) == 0) {
            if (out_block) *out_block = b;
            pthread_mutex_unlock(&db->Lock);
            return TRUE;
        }
    }
    if (out_block) *out_block = nullptr;
    pthread_mutex_unlock(&db->Lock);
    return FALSE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseEnumerate(RTL_TRACE_DATABASE_ *db, RTL_TRACE_ENUMERATE_ *enumerator, RTL_TRACE_BLOCK_ **out_block)
{
    NTSTATUS pst = 0;
    if (!valid_trace_db(db)) return FALSE;
    if (!enumerator || !tt_probe_write_range(enumerator, sizeof(*enumerator), &pst)) return FALSE;
    if (!out_block || !tt_probe_write_range(out_block, sizeof(*out_block), &pst)) return FALSE;

    pthread_mutex_lock(&db->Lock);
    if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }

    if (enumerator->Database == nullptr) {
        enumerator->Database = db;
        enumerator->Index = 0;
        enumerator->Block = nullptr;
    } else if (enumerator->Database != db) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }

    RTL_TRACE_BLOCK_ *cur = enumerator->Block;
    if (cur) {
        if (!tt_probe_read_range(cur, sizeof(*cur), &pst) || cur->Magic != kTraceBlockMagic) {
            pthread_mutex_unlock(&db->Lock);
            return FALSE;
        }
        cur = cur->Next;
        if (!cur) enumerator->Index++;
    }
    while (!cur && enumerator->Index < db->NoOfBuckets) {
        cur = db->Buckets[enumerator->Index];
        if (!cur) enumerator->Index++;
    }
    enumerator->Block = cur;
    *out_block = cur;
    pthread_mutex_unlock(&db->Lock);
    return cur != nullptr ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseLock(RTL_TRACE_DATABASE_ *db)
{
    if (!valid_trace_db(db)) return FALSE;
    pthread_mutex_lock(&db->Lock);
    if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    db->LockOwner = pthread_self();
    db->LockDepth++;
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseUnlock(RTL_TRACE_DATABASE_ *db)
{
    if (!valid_trace_db(db)) return FALSE;
    if (pthread_mutex_trylock(&db->Lock) != 0) return FALSE;
    if (db->LockDepth == 0 || !pthread_equal(db->LockOwner, pthread_self())) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    db->LockDepth--;
    if (db->LockDepth == 0) db->LockOwner = 0;
    pthread_mutex_unlock(&db->Lock); /* release trylock recursion */
    pthread_mutex_unlock(&db->Lock); /* release caller's Lock() acquisition */
    return TRUE;
}

static WINAPI BOOLEAN tt_RtlTraceDatabaseValidate(RTL_TRACE_DATABASE_ *db)
{
    if (!valid_trace_db(db)) return FALSE;
    pthread_mutex_lock(&db->Lock);
    if (__atomic_load_n(&db->Magic, __ATOMIC_ACQUIRE) != kTraceDbMagic) {
        pthread_mutex_unlock(&db->Lock);
        return FALSE;
    }
    SIZE_T counted = 0;
    bool ok = true;
    for (ULONG i = 0; i < db->NoOfBuckets && ok; i++) {
        for (RTL_TRACE_BLOCK_ *b = db->Buckets[i]; b; b = b->Next) {
            NTSTATUS pst = 0;
            if (!tt_probe_read_range(b, sizeof(*b), &pst) || b->Magic != kTraceBlockMagic ||
                !b->Trace || b->Size == 0 || b->Size > kMaxTraceCount) {
                ok = false;
                break;
            }
            counted++;
            if (counted > db->NoOfTraces) {
                ok = false;
                break;
            }
        }
    }
    if (counted != db->NoOfTraces) ok = false;
    pthread_mutex_unlock(&db->Lock);
    return ok ? TRUE : FALSE;
}

TT_EXPORTS("ntdll", ntdll_trace_ext,
    TT_X(DbgQueryDebugFilterState), TT_X(DbgSetDebugFilterState), TT_X(DbgPrintReturnControlC),
    TT_X(RtlUnhandledExceptionFilter), TT_X(RtlUnhandledExceptionFilter2), TT_X(RtlCaptureStackContext),
    TT_X(RtlAssert2), TT_X(RtlApplicationVerifierStop), TT_X(RtlDebugPrintTimes),
    TT_X(RtlInitializeStackTraceDataBase), TT_X(RtlLogStackBackTrace), TT_X(RtlQueryProcessBackTraceInformation),
    TT_X(RtlTraceDatabaseCreate), TT_X(RtlTraceDatabaseDestroy), TT_X(RtlTraceDatabaseAdd),
    TT_X(RtlTraceDatabaseFind), TT_X(RtlTraceDatabaseEnumerate), TT_X(RtlTraceDatabaseLock),
    TT_X(RtlTraceDatabaseUnlock), TT_X(RtlTraceDatabaseValidate))
