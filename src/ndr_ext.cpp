/*
 * rpcrt4 NDR extensions:
 *  - Exported NDR20 type marshaling/unmarshaling/sizing/memory-sizing/freeing entry points
 *    (backed directly by Titania's ndr::Eng walker in src/ndr.cpp)
 *  - Full pointer translation tables (NdrFullPointer*)
 *  - NDR type/procedure pickling / serialization handles (Mes*, NdrMes*)
 *  - Context handle marshaling/unmarshaling (NDRCContext*, NDRSContext*, NdrClient/ServerContext*)
 *  - /Os client, server, proxy, and stub buffer helpers (NdrClientInitializeNew, NdrServerInitializeNew,
 *    NdrGetBuffer, NdrFreeBuffer, NdrSendReceive, NdrProxy*, NdrStub*, NdrAllocate, NdrConvert*,
 *    NdrCorrelation*, NdrClearOutParameters, NdrGetUserMarshalInfo, NdrMapCommAndFaultStatus)
 *  - Async NDR call entry points (NdrAsyncClientCall, Ndr64AsyncClientCall, NdrAsyncServerCall, NdrAsyncStubCall)
 *  - ITypeInfo proxy/stub creation (CreateProxyFromTypeInfo, CreateStubFromTypeInfo)
 */
#include "ndr_engine.h"
#include "orpc.h"
#include "util/builtin_api.h"
#include "util/code_ptr.h"
#include "util/com_publish.h"
#include "util/com_slots.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <new>
#include <pthread.h>
#include <set>
#include <string.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace ndr;

namespace ttndr_ext {
struct TYPEATTR_ {
    GUID guid;
    DWORD lcid;
    DWORD dwReserved;
    LONG memidConstructor;
    LONG memidDestructor;
    WCHAR *lpstrSchema;
    ULONG cbSizeInstance;
    int typekind;
    WORD cFuncs;
    WORD cVars;
    WORD cImplTypes;
    WORD cbSizeVft;
    WORD cbAlignment;
    WORD wTypeFlags;
    WORD wMajorVerNum;
    WORD wMinorVerNum;
};
struct ITypeInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(TYPEATTR_ **ppTypeAttr) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT, void **) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT, void **) = 0;
    virtual HRESULT WINAPI GetNames(LONG, void **, UINT, UINT *) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT, int *) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT, LONG *) = 0;
    virtual HRESULT WINAPI Invoke(void *, LONG, WORD, void *, void *, void *, UINT *) = 0;
    virtual HRESULT WINAPI GetDocumentation(LONG, void **, void **, DWORD *, void **) = 0;
    virtual HRESULT WINAPI GetDllEntry(LONG, int, void **, void **, WORD *) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(DWORD, ITypeInfo_ **) = 0;
    virtual HRESULT WINAPI AddressOfMember(LONG, int, void **) = 0;
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetMops(LONG, void **) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(void **, UINT *) = 0;
    virtual void WINAPI ReleaseTypeAttr(TYPEATTR_ *pTypeAttr) = 0;
};
struct IPSFactoryBuf_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateProxy(tt::IUnknown *, const GUID &, void **, void **) = 0;
    virtual HRESULT WINAPI CreateStub(const GUID &, tt::IUnknown *, void **) = 0;
};
} // namespace ttndr_ext
using namespace ttndr_ext;

namespace {

TT_DEFINE_CACHED_API(api)

WINAPI void raise_rpc(DWORD status)
{
    api<void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *)>("kernel32", "RaiseException")(status, 0, 0, nullptr);
}
[[gnu::noinline, gnu::cold]] static WINAPI void raise_rpc_ms(DWORD status)
{
    raise_rpc(status);
}

inline int16_t rd_s16(const uint8_t *p) { int16_t v; memcpy(&v, p, 2); return v; }
inline uint16_t rd_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
inline uint32_t rd_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

/* RAII guard that derives a safe non-wrapping BufferEnd when unset and restores it on exit (before any SEH raise) */
struct BufferEndGuard {
    MIDL_STUB_MESSAGE_ *m;
    uint8_t *orig_end;
    bool modified;
    [[gnu::noinline, gnu::cold]] void derive_end(const MIDL_STUB_MESSAGE_ &ms)
    {
        uintptr_t cur = (uintptr_t)ms.Buffer;
        uintptr_t derived = 0;
        if (ms.BufferStart && ms.BufferLength && (uintptr_t)ms.BufferStart <= cur) {
            uint64_t end64 = (uint64_t)(uintptr_t)ms.BufferStart + (uint64_t)ms.BufferLength;
            if (end64 >= cur && end64 <= (uint64_t)(~(uintptr_t)0)) derived = (uintptr_t)end64;
        }
        RPC_MESSAGE_ rms{};
        if (!derived && ms.RpcMsg && tt_peek_copy(&rms, ms.RpcMsg, sizeof rms) && rms.Buffer && rms.BufferLength) {
            uintptr_t rb = (uintptr_t)rms.Buffer;
            uint64_t end64 = (uint64_t)rb + (uint64_t)rms.BufferLength;
            if (rb <= cur && end64 >= cur && end64 <= (uint64_t)(~(uintptr_t)0)) derived = (uintptr_t)end64;
        }
        if (!derived) {
            uintptr_t room = (~(uintptr_t)0) - cur;
            uintptr_t cap = room < (uintptr_t)0x7FFFFFFFu ? room : (uintptr_t)0x7FFFFFFFu;
            derived = cur + cap;
        }
        uint8_t *new_end = (uint8_t *)derived;
        if (tt_poke_copy(&m->BufferEnd, &new_end, sizeof new_end)) modified = true;
    }
    __attribute__((always_inline)) explicit BufferEndGuard(MIDL_STUB_MESSAGE_ *msg) : m(msg), orig_end(nullptr), modified(false)
    {
        if (!m) return;
        MIDL_STUB_MESSAGE_ ms{};
        if (!tt_peek_copy(&ms, m, sizeof ms) || !ms.Buffer) return;
        orig_end = ms.BufferEnd;
        if (__builtin_expect(!ms.BufferEnd || ms.BufferEnd < ms.Buffer, 0)) derive_end(ms);
    }
    __attribute__((always_inline)) ~BufferEndGuard()
    {
        if (__builtin_expect(modified && m, 0)) (void)tt_poke_copy(&m->BufferEnd, &orig_end, sizeof orig_end);
    }
};

/* ---- error-returning helpers into ndr::Eng (so C++ destructors run BEFORE SEH raise_rpc) ---- */

WINAPI DWORD eng_marshal_err(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !fmt || !tt_mem_writable(m, sizeof(*m)) || !tt_mem_readable(fmt, 1) || !m->Buffer) return RPC_S_INVALID_ARG;
    BufferEndGuard bg(m);
    Eng e(m, M_MARSHAL);
    e.unique_ids = 0xFFFFFFFFu;
    if (is_ptr_val) {
        FullPtr fp;
        if (!m->FullPtrXlatTables) e.full = &fp;
        void *slot = mem;
        e.pointer((uint8_t *)&slot, fmt, true);
    } else if (is_iface_val) {
        void *slot = mem;
        e.iface((uint8_t *)&slot, fmt, true);
    } else {
        e.walk(mem, fmt);
    }
    return e.err;
}

unsigned char *eng_marshal(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    DWORD err = eng_marshal_err(m, mem, fmt, is_ptr_val, is_iface_val);
    if (err) raise_rpc(err);
    return nullptr;
}

[[gnu::noinline]] WINAPI DWORD eng_unmarshal_err(MIDL_STUB_MESSAGE_ *m, unsigned char **ppmem, const uint8_t *fmt, unsigned char must_alloc, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !ppmem || !fmt || !tt_mem_writable(m, sizeof(*m)) || !tt_mem_writable(ppmem, sizeof(*ppmem)) ||
        !tt_mem_readable(fmt, 1) || !m->Buffer) return RPC_S_INVALID_ARG;
    BufferEndGuard bg(m);
    Eng e(m, M_UNMARSHAL);
    e.must_alloc = must_alloc != 0;
    std::vector<LogEntry> log;
    e.log = &log;
    std::vector<Check> checks;
    e.checks = &checks;
    if (is_ptr_val) {
        e.pointer((uint8_t *)ppmem, fmt, true);
    } else if (is_iface_val) {
        e.iface((uint8_t *)ppmem, fmt, true);
    } else {
        if (must_alloc || !*ppmem) {
            size_t sz = e.wire_memsize(fmt);
            if (!e.err) {
                if (!sz) sz = e.memsize(fmt);
                if (!sz) sz = 16;
                void *old = *ppmem;
                *ppmem = (unsigned char *)e.alloc(sz);
                if (*ppmem) e.note_slot((void **)ppmem, old);
            }
        }
        if (!e.err && *ppmem) e.walk(*ppmem, fmt);
    }
    if (!e.err) {
        if (!m->StackTop) {
            checks.erase(std::remove_if(checks.begin(), checks.end(), [](const Check &c) {
                uint8_t k = c.d[0] & 0xF0;
                return k == 0x20 || k == 0x80;
            }), checks.end());
        }
        e.finish_checks();
    }
    if (e.err) e.rollback();
    return e.err;
}

unsigned char *eng_unmarshal(MIDL_STUB_MESSAGE_ *m, unsigned char **ppmem, const uint8_t *fmt, unsigned char must_alloc, bool is_ptr_val, bool is_iface_val)
{
    DWORD err = eng_unmarshal_err(m, ppmem, fmt, must_alloc, is_ptr_val, is_iface_val);
    if (err) raise_rpc(err);
    return nullptr;
}

[[gnu::noinline]] WINAPI DWORD eng_buffersize_err(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !fmt || !tt_mem_writable(m, sizeof(*m)) || !tt_mem_readable(fmt, 1)) return RPC_S_INVALID_ARG;
    Eng e(m, M_MARSHAL);
    e.dry = true;
    uint8_t *saved_buf = m->Buffer;
    m->Buffer = (uint8_t *)(uintptr_t)m->BufferLength;
    if (is_ptr_val) {
        void *slot = mem;
        e.pointer((uint8_t *)&slot, fmt, true);
    } else if (is_iface_val) {
        void *slot = mem;
        e.iface((uint8_t *)&slot, fmt, true);
    } else {
        e.walk(mem, fmt);
    }
    uintptr_t end_off = (uintptr_t)m->Buffer;
    m->Buffer = saved_buf;
    if (e.err) return e.err;
    if (end_off > UINT32_MAX) return RPC_X_BAD_STUB_DATA;
    m->BufferLength = (ULONG)(end_off & 0xFFFFFFFFu);
    return 0;
}

void eng_buffersize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    DWORD err = eng_buffersize_err(m, mem, fmt, is_ptr_val, is_iface_val);
    if (err) raise_rpc(err);
}

/* m->Buffer goes behind the value, as the NdrXxxMemorySize functions leave it on Windows: a trial unmarshalling into
 * scratch memory, without the program's allocator */
static DWORD skip_value(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt, size_t sz, uint64_t *mem_tally)
{
    void *scratch = calloc(1, sz ? sz : 1);
    if (!scratch) return RPC_S_OUT_OF_MEMORY;
    uint8_t *start = m->Buffer;
    auto alloc = m->pfnAllocate; auto release = m->pfnFree;
    m->pfnAllocate = nullptr; m->pfnFree = nullptr;
    std::vector<LogEntry> log;
    std::vector<Check> checks;
    Eng e(m, M_UNMARSHAL);
    FullPtr fp;   /* a full pointer's repeated id has no data behind it */
    e.full = &fp;
    e.trial = e.must_alloc = true;
    e.log = &log;
    e.checks = &checks;
    e.mem_tally = mem_tally;
    e.walk((uint8_t *)scratch, fmt);
    DWORD err = e.err;
    e.rollback();
    m->pfnAllocate = alloc; m->pfnFree = release;
    free(scratch);
    if (err) m->Buffer = start;
    return err == ERR_TRIAL_UNKNOWN ? 0 : err;
}
[[gnu::noinline]] WINAPI DWORD eng_memsize_err(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt, ULONG *out_sz)
{
    if (!m || !fmt || !tt_mem_writable(m, sizeof(*m)) || !tt_mem_readable(fmt, 1) || !m->Buffer) return RPC_S_INVALID_ARG;
    BufferEndGuard bg(m);
    Eng e(m, M_UNMARSHAL);
    size_t sz = e.wire_memsize(fmt);
    if (!e.err && !sz) sz = e.memsize(fmt);
    if (e.err) return e.err;
    uint64_t total = (uint64_t)m->MemorySize;
    uint8_t fc = fmt[0];
    if (fc == FC_STRUCT || fc == FC_PSTRUCT || fc == FC_CSTRUCT || fc == FC_CPSTRUCT ||
        fc == FC_CVSTRUCT || fc == FC_BOGUS_STRUCT || fc == FC_HARD_STRUCT) {
        uint64_t al = (uint64_t)fmt[1] + 1u;
        if (al > 1) total = (total + al - 1) & ~(al - 1);
    }
    total += (uint64_t)sz;
    if (total > 0x7FFFFFFFu) return RPC_S_OUT_OF_MEMORY;
    if (DWORD err = skip_value(m, fmt, sz, &total)) return err;
    if (total > 0x7FFFFFFFu) return RPC_S_OUT_OF_MEMORY;
    m->MemorySize = (ULONG)total;
    if (out_sz) *out_sz = m->MemorySize;
    return 0;
}

ULONG eng_memsize(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt)
{
    ULONG res = 0;
    if (m) (void)tt_probe_peek_copy(&res, &m->MemorySize, sizeof(res));
    DWORD err = eng_memsize_err(m, fmt, &res);
    if (err) { raise_rpc(err); return res; }
    return res;
}

[[gnu::noinline]] WINAPI void eng_free(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !fmt || !tt_mem_writable(m, sizeof(*m)) || !tt_mem_readable(fmt, 1)) return;
    if (!mem && !is_ptr_val && !is_iface_val) return;
    Eng e(m, M_FREE);
    if (is_ptr_val) {
        void *slot = mem;
        e.pointer((uint8_t *)&slot, fmt, true);
    } else if (is_iface_val) {
        void *slot = mem;
        e.iface((uint8_t *)&slot, fmt, true);
    } else {
        e.walk(mem, fmt);
    }
}

/* ---- Xmit / RepAs support ---- */
struct XMIT_ROUTINE_QUINTUPLE_ {
    void (WINAPI *pfnTranslateToXmit)(MIDL_STUB_MESSAGE_ *);
    void (WINAPI *pfnTranslateFromXmit)(MIDL_STUB_MESSAGE_ *);
    void (WINAPI *pfnFreeXmit)(MIDL_STUB_MESSAGE_ *);
    void (WINAPI *pfnFreeInst)(MIDL_STUB_MESSAGE_ *);
};

const XMIT_ROUTINE_QUINTUPLE_ *xmit_entry(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt, const uint8_t **xmit_fmt)
{
    if (!m || !fmt || !m->StubDesc || !m->StubDesc->aXmitQuintuple) return nullptr;
    uint16_t idx = rd_u16(fmt + 2);
    const uint8_t *xf = fmt + 8 + rd_s16(fmt + 8);
    if (xmit_fmt) *xmit_fmt = xf;
    return &((const XMIT_ROUTINE_QUINTUPLE_ *)m->StubDesc->aXmitQuintuple)[idx];
}

/* ---- Full Pointer Translation Tables (lock held across lookup + mutation) ---- */
struct FullPtrEntry {
    void *ptr;
    ULONG ref_id;
    uint8_t state;
};
struct FullPtrXlatImpl {
    void *ref_to_ptr_table;
    void *ptr_to_ref_table;
    ULONG next_ref_id;
    ULONG xlat_side;
    uint32_t magic;
    std::unordered_map<void *, FullPtrEntry> by_ptr;
    std::unordered_map<ULONG, FullPtrEntry> by_id;
};
constexpr uint32_t FPXLAT_MAGIC = 0x584C4650; /* 'PFLX' */
pthread_mutex_t g_ndr_handles_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_live_fpxlat;
std::unordered_set<void *> g_live_mes;

FullPtrXlatImpl *fpxlat_locked(void *tables)
{
    if (!tables || g_live_fpxlat.find(tables) == g_live_fpxlat.end()) return nullptr;
    FullPtrXlatImpl *t = (FullPtrXlatImpl *)tables;
    return t->magic == FPXLAT_MAGIC ? t : nullptr;
}

/* ---- Pickling / Serialization (Mes*) ---- */
typedef void (WINAPI *MIDL_ES_ALLOC_)(void *state, char **pbuffer, unsigned int *psize);
typedef void (WINAPI *MIDL_ES_WRITE_)(void *state, char *buffer, unsigned int size);
typedef void (WINAPI *MIDL_ES_READ_)(void *state, char **pbuffer, unsigned int *psize);

enum : DWORD {
    MES_ENCODE_ = 0,
    MES_DECODE_ = 1,
    MES_ENCODE_NDR64_ = 2,
};
enum : DWORD {
    MES_INCREMENTAL_HANDLE_ = 0,
    MES_FIXED_BUFFER_HANDLE_ = 1,
    MES_DYNAMIC_BUFFER_HANDLE_ = 2,
};
struct MesHandle {
    uint32_t magic;
    std::atomic<uint32_t> refs;
    std::atomic<bool> closed;
    DWORD style;
    std::atomic<DWORD> opcode;
    void *user_state;
    MIDL_ES_ALLOC_ alloc_fn;
    MIDL_ES_WRITE_ write_fn;
    MIDL_ES_READ_ read_fn;
    char *fixed_buf;
    char **dyn_buf;
    ULONG buf_size;
    ULONG *encoded_size;
    ULONG decode_pos;
    bool header_done;
};
constexpr uint32_t MES_MAGIC = 0x4853454D; /* 'MESH' */
static void mes_release(void *p)
{
    auto *h = (MesHandle *)p;
    if (!h) return;
    if (h->refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
        delete h;
}
struct MesRef {
    MesHandle *h = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit MesRef(void *handle)
        : undo((void *)nullptr, mes_release)
    {
        if (!handle) return;
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if (g_live_mes.find(handle) == g_live_mes.end()) return;
        auto *m = (MesHandle *)handle;
        if (m->magic != MES_MAGIC) return;
        m->refs.fetch_add(1, std::memory_order_relaxed);
        h = m;
        undo.held(m);
    }
    __attribute__((always_inline)) ~MesRef()
    {
        if (!h) return;
        undo.end();
        mes_release(h);
    }
    MesRef(const MesRef &) = delete;
    MesRef &operator=(const MesRef &) = delete;
    explicit operator bool() const { return h != nullptr; }
    MesHandle *operator->() const { return h; }
    MesHandle *get() const { return h; }
};
bool register_mes(MesHandle *h)
{
    h->refs.store(1, std::memory_order_relaxed);
    h->closed.store(false, std::memory_order_relaxed);
    tt::SysvScopedLock l(g_ndr_handles_lock);
    if (!tt::try_hash_insert_probe(g_live_mes)) return false;
    g_live_mes.insert(h);
    return true;
}

/* ---- Stub buffer header (matching rpcproxy.cpp) ---- */
struct CInterfaceStubHeader_ { const GUID *piid; const void *pServerInfo; ULONG DispatchTableCount; const void *pDispatchTable; };
struct CInterfaceStubVtbl_ { CInterfaceStubHeader_ header; void *vtbl[10]; };
struct CStdStubBuffer_ { const void *lpVtbl; LONG RefCount; tt::IUnknown *pvServerObject; const void *pCallFactoryVtbl; const GUID *pAsyncIID;
                         void *pPSFactory; const void *pRMBVtbl; };

/* ---- NDR_USER_MARSHAL_INFO ---- */
struct NDR_USER_MARSHAL_INFO_LEVEL1_ {
    void *Buffer;
    ULONG BufferSize;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    IRpcChannelBuffer_ *pRpcChannelBuffer;
    ULONG_PTR Reserved[5];
};
struct NDR_USER_MARSHAL_INFO_ {
    ULONG InformationLevel;
    NDR_USER_MARSHAL_INFO_LEVEL1_ Level1;
};

/* ---- RPC_ASYNC_STATE layout (rpcasync.h) ---- */
struct RPC_ASYNC_STATE_ {
    unsigned int Size;
    ULONG Signature;
    LONG Lock;
    ULONG Flags;
    void *StubInfo;
    void *UserInfo;
    void *RuntimeInfo;
    int Event;
    int NotificationType;
    union {
        struct { void *NotificationRoutine; HANDLE hThread; } APC;
        struct { HANDLE hIOPort; DWORD dwNumberOfBytesTransferred; DWORD_PTR dwCompletionKey; void *lpOverlapped; } IOC;
        struct { HWND hWnd; UINT Msg; } Hwnd;
        HANDLE hEvent;
        void *NotificationRoutine;
    } u;
    LONG_PTR Reserved[4];
};
constexpr ULONG RPC_ASYNC_SIG = 0x43595341u; /* 'ASYC' */

/* Bounds-checked 4-byte align + 20-byte context-handle wire check */
WINAPI bool ctx_buf_advance_check(MIDL_STUB_MESSAGE_ *m, uint8_t **aligned_out, uint8_t **cur_out = nullptr)
{
    uint8_t *buf = nullptr;   /* read once: another thread may move m->Buffer under us */
    if (!m || !tt_peek_copy(&buf, &m->Buffer, sizeof buf) || !buf) return false;
    uintptr_t cur = (uintptr_t)buf;
    uintptr_t al = (cur + 3u) & ~(uintptr_t)3u;
    if (al < cur || al > (~(uintptr_t)0) - 20u) return false;
    uint8_t *end = nullptr;
    if (!tt_peek_copy(&end, &m->BufferEnd, sizeof end)) return false;
    decltype(m->RpcMsg) rpc_msg_ptr = nullptr;
    if (!tt_peek_copy(&rpc_msg_ptr, &m->RpcMsg, sizeof rpc_msg_ptr)) return false;
    /* /Os stubs call I_RpcGetBuffer and overwrite m->Buffer without updating m->BufferEnd (still the request buffer) */
    if (rpc_msg_ptr) {
        std::remove_pointer_t<decltype(m->RpcMsg)> rpc_msg = {};
        if (tt_peek_copy(&rpc_msg, rpc_msg_ptr, sizeof rpc_msg) && rpc_msg.Buffer && rpc_msg.BufferLength) {
            uintptr_t rb = (uintptr_t)rpc_msg.Buffer;
            uintptr_t re = rb + rpc_msg.BufferLength;
            if (re >= rb && cur >= rb && cur <= re) end = (uint8_t *)re;
        }
    }
    if (end && (uint8_t *)(al + 20u) > end) return false;
    *aligned_out = (uint8_t *)al;
    if (cur_out) *cur_out = buf;
    return true;
}

TT_GUID(IID_IPSF_, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);

} // namespace

/* ================================================================== Simple Type */

static WINAPI void tt_NdrSimpleTypeMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, unsigned char fc)
{
    if (!m || !mem || !tt_mem_writable(m, sizeof(*m)) || !m->Buffer) { raise_rpc(RPC_S_INVALID_ARG); return; }
    uint32_t msz = base_mem_size(fc);
    if (msz && !tt_mem_readable(mem, msz)) { raise_rpc(RPC_S_INVALID_ARG); return; }
    DWORD err = 0;
    {
        BufferEndGuard bg(m);
        Eng e(m, M_MARSHAL);
        e.base(mem, fc);
        err = e.err;
    }
    if (err) raise_rpc(err);
}
[[gnu::noinline]] static WINAPI void tt_NdrSimpleTypeUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, unsigned char fc)
{
    if (!m || !mem || !tt_mem_writable(m, sizeof(*m)) || !m->Buffer) { raise_rpc(RPC_S_INVALID_ARG); return; }
    uint32_t msz = base_mem_size(fc);
    if (msz && !tt_mem_writable(mem, msz)) { raise_rpc(RPC_S_INVALID_ARG); return; }
    DWORD err = 0;
    {
        BufferEndGuard bg(m);
        Eng e(m, M_UNMARSHAL);
        e.base(mem, fc);
        err = e.err;
    }
    if (err) raise_rpc(err);
}

/* ================================================================== Pointer */

static bool in_rpc_buf(const MIDL_STUB_MESSAGE_ *m, const void *p)
{
    return m && m->BufferStart && m->BufferEnd &&
           (const uint8_t *)p >= m->BufferStart && (const uint8_t *)p < m->BufferEnd;
}
static WINAPI int tt_NdrFullPointerFree(void *tables, void *ptr);
static DWORD ptr_unmarshal_err(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char must_alloc, std::unordered_set<const uint8_t *> *rp_vis)
{
    if (!m || !pp || !f || !tt_mem_writable(m, sizeof(*m)) ||
        !tt_mem_writable(pp, sizeof(*pp)) || !m->Buffer)
        return RPC_S_INVALID_ARG;
    uint8_t fh[4] = {};
    if (!tt_probe_peek_copy(fh, f, 2)) return RPC_S_INVALID_ARG;
    if (tt_stack_ends(65536) || fh[0] < FC_RP || fh[0] > FC_FP) return RPC_X_BAD_STUB_DATA;
    uint8_t kind = fh[0], attr = fh[1];
    std::unordered_set<const uint8_t *> local_rp;
    if (!rp_vis) rp_vis = &local_rp;
    if (kind == FC_RP) {
        if (rp_vis->count(f)) return RPC_X_BAD_STUB_DATA;
        if (!tt::try_hash_insert_probe(*rp_vis)) return RPC_S_OUT_OF_MEMORY;
        rp_vis->insert(f);
    } else {
        rp_vis->clear();
    }
    const uint8_t *target = nullptr;
    if (attr & FC_SIMPLE_POINTER) {
        target = f + 2;
    } else {
        if (!tt_probe_peek_copy(fh + 2, f + 2, 2)) return RPC_S_INVALID_ARG;
        target = f + 2 + rd_s16(fh + 2);
    }
    uint8_t target_fc = 0;
    if (!tt_probe_peek_copy(&target_fc, target, 1)) return RPC_S_INVALID_ARG;
    unsigned char *cur_pp = nullptr;
    if (!tt_probe_peek_copy(&cur_pp, pp, sizeof(cur_pp))) return RPC_S_INVALID_ARG;
    auto write_pp = [&](unsigned char *val) -> bool {
        return tt_mem_writable(pp, sizeof(*pp)) && tt_probe_poke_copy(pp, &val, sizeof(val));
    };
    if (kind != FC_FP) {
        if (!(attr & (FC_SIMPLE_POINTER | FC_POINTER_DEREF)) && target_fc >= FC_RP && target_fc <= FC_FP) {
            if (kind != FC_RP) {
                BufferEndGuard bg(m);
                Eng e(m, M_UNMARSHAL);
                uint32_t id = 0; e.align(4); e.get(&id, 4);
                if (e.err) return e.err;
                if (!id) return write_pp(nullptr) ? 0 : RPC_S_INVALID_ARG;
            }
            return ptr_unmarshal_err(m, pp, target, must_alloc, rp_vis);
        }
        if ((attr & FC_SIMPLE_POINTER) && base_wire_size(target_fc)) {
            BufferEndGuard bg(m);
            Eng e(m, M_UNMARSHAL);
            uint32_t id = 1;
            if (kind != FC_RP) {
                e.align(4); e.get(&id, 4);
                if (e.err) return e.err;
                if (!id) return write_pp(nullptr) ? 0 : RPC_S_INVALID_ARG;
            }
            uint32_t wire = base_wire_size(target_fc), msz = base_mem_size(target_fc);
            if (!m->IsClient && target_fc != FC_ENUM16 && wire == msz) {
                e.align(wire);
                if (e.left() < wire) return RPC_X_BAD_STUB_DATA;
                unsigned char *out_p = m->Buffer;
                if (!write_pp(out_p)) return RPC_S_INVALID_ARG;
                m->Buffer += wire;
                return 0;
            }
            unsigned char *dst = (m->IsClient && cur_pp) ? cur_pp : nullptr;
            bool alloced = false;
            if (!dst) {
                dst = (unsigned char *)e.alloc(msz);
                if (!dst) return e.err ? e.err : RPC_S_OUT_OF_MEMORY;
                alloced = true;
            }
            if (!tt_mem_writable(dst, msz)) {
                if (alloced) e.release(dst);
                return RPC_S_INVALID_ARG;
            }
            e.base(dst, target_fc);
            if (e.err) { if (alloced) e.release(dst); return e.err; }
            if (!write_pp(dst)) { if (alloced) e.release(dst); return RPC_S_INVALID_ARG; }
            return 0;
        }
        /* Server-side zero-copy: conformant unsized strings point straight into the RPC buffer
         * (Windows ignores fMustAlloc for server-side top-level pointer unmarshalling of inline-compatible types) */
        if (!m->IsClient && (attr & FC_SIMPLE_POINTER) &&
            (target_fc == FC_C_CSTRING || target_fc == FC_C_WSTRING)) {
            uint8_t str_pad = 0;
            if (!tt_probe_peek_copy(&str_pad, target + 1, 1)) return RPC_S_INVALID_ARG;
            if (str_pad != FC_STRING_SIZED) {
                BufferEndGuard bg(m);
                Eng e(m, M_UNMARSHAL);
                if (kind != FC_RP) {
                    uint32_t id = 0; e.align(4); e.get(&id, 4);
                    if (e.err) return e.err;
                    if (!id) return write_pp(nullptr) ? 0 : RPC_S_INVALID_ARG;
                }
                uint32_t cs = target_fc == FC_C_WSTRING ? 2 : 1;
                uint32_t mx = 0, off = 0, act = 0;
                e.align(4); e.get(&mx, 4); e.get(&off, 4); e.get(&act, 4);
                if (e.err) return e.err;
                if (off || act > mx || !act || (uint64_t)act * cs > e.left()) return RPC_S_INVALID_BOUND;
                if (!tt_mem_readable(m->Buffer, (size_t)act * cs)) return RPC_X_BAD_STUB_DATA;
                if (cs == 1 ? m->Buffer[act - 1] : rd_u16(m->Buffer + (size_t)2 * (act - 1))) return RPC_S_INVALID_BOUND;
                unsigned char *out_p = m->Buffer;
                if (!write_pp(out_p)) return RPC_S_INVALID_ARG;
                m->Buffer += (size_t)act * cs;
                return 0;
            }
        }
        /* Server-side zero-copy: simple structs (FC_STRUCT, plus 32-bit FC_PSTRUCT where wire size == memory size)
         * point straight into the RPC buffer; on x64 FC_PSTRUCT pointer slots are 8B vs 4B wire so fall through */
        if (!m->IsClient && !(attr & (FC_SIMPLE_POINTER | FC_POINTER_DEREF)) &&
            (target_fc == FC_STRUCT || (sizeof(void *) == 4 && target_fc == FC_PSTRUCT))) {
            uint8_t sh[4] = {};
            if (!tt_probe_peek_copy(sh, target, sizeof(sh))) return RPC_S_INVALID_ARG;
            BufferEndGuard bg(m);
            Eng e(m, M_UNMARSHAL);
            std::vector<LogEntry> log;
            e.log = &log;
            std::vector<Deferred> local;
            e.defer = &local;
            if (kind != FC_RP) {
                uint32_t id = 0; e.align(4); e.get(&id, 4);
                if (e.err) return e.err;
                if (!id) return write_pp(nullptr) ? 0 : RPC_S_INVALID_ARG;
            }
            uint32_t al = sh[1] + 1u, sz = rd_u16(sh + 2);
            e.align(al);
            if (e.left() < sz) return RPC_X_BAD_STUB_DATA;
            unsigned char *base = m->Buffer;
            if (sz && !tt_mem_readable(base, sz)) return RPC_X_BAD_STUB_DATA;
            m->Buffer += sz;
            if (target_fc == FC_PSTRUCT) {
                std::vector<uint8_t> wire_copy;
                if (sz) {
                    if (!tt::try_vec_grow(wire_copy, sz)) return RPC_S_OUT_OF_MEMORY;
                    wire_copy.resize(sz);
                    if (!tt_peek_copy(wire_copy.data(), base, sz)) return RPC_X_BAD_STUB_DATA;
                }
                e.cur_struct = base;
                uint8_t *saved_end = m->BufferEnd;
                m->BufferEnd = wire_copy.data() + wire_copy.size();
                e.pointer_layout(target + 4, base, wire_copy.data(), 1);
                m->BufferEnd = saved_end;
                if (!e.err) e.run_deferred(local);
                if (e.err) { e.rollback(); return e.err; }
            }
            if (!write_pp(base)) { e.rollback(); return RPC_S_INVALID_ARG; }
            return 0;
        }
        if ((attr & FC_POINTER_DEREF) && target_fc >= FC_RP && target_fc <= FC_FP) {
            if (kind != FC_RP) {
                BufferEndGuard bg(m);
                Eng e(m, M_UNMARSHAL);
                uint32_t id = 0; e.align(4); e.get(&id, 4);
                if (e.err) return e.err;
                if (!id) return write_pp(nullptr) ? 0 : RPC_S_INVALID_ARG;
            }
            bool keep = cur_pp && (m->IsClient || (attr & FC_ALLOCED_ON_STACK));
            unsigned char *slot = keep ? cur_pp : nullptr;
            bool alloced = false;
            if (!slot) {
                Eng e(m, M_UNMARSHAL);
                slot = (unsigned char *)e.alloc(sizeof(void *));
                if (!slot) return e.err ? e.err : RPC_S_OUT_OF_MEMORY;
                void *z = nullptr;
                if (!tt_mem_writable(slot, sizeof(void *)) || !tt_probe_poke_copy(slot, &z, sizeof(z))) {
                    e.release(slot);
                    return RPC_S_INVALID_ARG;
                }
                alloced = true;
            }
            DWORD err = ptr_unmarshal_err(m, (unsigned char **)slot, target, must_alloc, rp_vis);
            if (err) {
                if (alloced) { Eng e(m, M_UNMARSHAL); e.release(slot); }
                return err;
            }
            if (!write_pp(slot)) {
                if (alloced) { Eng e(m, M_UNMARSHAL); e.release(slot); }
                return RPC_S_INVALID_ARG;
            }
            return 0;
        }
    }
    return eng_unmarshal_err(m, pp, f, (m->IsClient && cur_pp) ? 0 : must_alloc, true, false);
}
static void ptr_free_impl(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f, std::set<std::pair<const void *, const void *>> *vis)
{
    if (!m || !mem || !f || tt_stack_ends(65536) || !tt_mem_writable(m, sizeof(*m))) return;
    std::set<std::pair<const void *, const void *>> local_vis;
    if (!vis) vis = &local_vis;
    std::pair<const void *, const void *> key{ mem, f };
    if (vis->count(key) || !tt::try_alloc_probe(sizeof(key) + 64u)) return;
    vis->insert(key);
    uint8_t fh[4] = {};
    if (!tt_probe_peek_copy(fh, f, 1)) return;
    if (fh[0] < FC_RP || fh[0] > FC_FP) { eng_free(m, mem, f, false, false); return; }
    if (!tt_probe_peek_copy(fh + 1, f + 1, 1)) return;
    uint8_t attr = fh[1];
    if (attr & FC_DONT_FREE) return;
    if (fh[0] == FC_FP && m->FullPtrXlatTables && !tt_NdrFullPointerFree(m->FullPtrXlatTables, mem)) return;
    const uint8_t *target = nullptr;
    if (attr & FC_SIMPLE_POINTER) {
        target = f + 2;
    } else {
        if (!tt_probe_peek_copy(fh + 2, f + 2, 2)) return;
        target = f + 2 + rd_s16(fh + 2);
    }
    uint8_t target_fc = 0;
    if (!tt_probe_peek_copy(&target_fc, target, 1)) return;
    if (!(attr & (FC_SIMPLE_POINTER | FC_POINTER_DEREF)) && (target_fc == FC_IP || (target_fc >= FC_RP && target_fc <= FC_FP))) {
        if (target_fc == FC_IP) eng_free(m, mem, target, false, true);
        else ptr_free_impl(m, mem, target, vis);
        return;
    }
    if (attr & FC_POINTER_DEREF) {
        unsigned char *inner = nullptr;
        if (tt_probe_peek_copy(&inner, mem, sizeof(inner)) && inner) {
            if (target_fc >= FC_RP && target_fc <= FC_FP) ptr_free_impl(m, inner, target, vis);
            else eng_free(m, inner, target, false, target_fc == FC_IP);
        }
    } else if (!(attr & FC_SIMPLE_POINTER) && !base_wire_size(target_fc)) {
        eng_free(m, mem, target, false, target_fc == FC_IP);
    }
    void (WINAPI *pfn_free)(void *) = nullptr;
    if (!(attr & FC_ALLOCED_ON_STACK) && !in_rpc_buf(m, mem) &&
        tt_probe_peek_copy(&pfn_free, &m->pfnFree, sizeof(pfn_free)) &&
        pfn_free && tt_code_callable((const void *)pfn_free)) {
        tt::AppCall app;
        pfn_free(mem);
    }
}

static WINAPI unsigned char *tt_NdrPointerMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, true, false); }
static WINAPI unsigned char *tt_NdrPointerUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma)
{
    DWORD err = ptr_unmarshal_err(m, pp, f, ma, nullptr);
    if (err) raise_rpc(err);
    return nullptr;
}
static WINAPI void tt_NdrPointerBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    uint8_t fc = 0;
    if (!m || !f || !tt_mem_writable(m, sizeof(*m)) || !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (fc < FC_RP || fc > FC_FP) return;
    eng_buffersize(m, mem, f, true, false);
}
static WINAPI int tt_NdrFullPointerQueryRefId(void *tables, ULONG ref_id, unsigned char query_type, void **pp);
static DWORD pointer_memsize_err(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    if (!m || !f || !tt_mem_writable(m, sizeof(*m)) || !m->Buffer) return RPC_S_INVALID_ARG;
    BufferEndGuard bg(m);
    Eng e(m, M_UNMARSHAL);
    uint64_t size = m->MemorySize;
    auto align_size = [&](uint64_t n) { size = (size + n - 1) & ~(n - 1); };
    std::unordered_set<const uint8_t *> rp_vis;
    for (;;) {
        uint8_t fh[4] = {};
        if (!tt_probe_peek_copy(fh, f, 2)) return RPC_S_INVALID_ARG;
        if (fh[0] < FC_RP || fh[0] > FC_FP) return RPC_X_BAD_STUB_DATA;
        if (fh[0] == FC_RP) {
            if (rp_vis.count(f)) return RPC_X_BAD_STUB_DATA;
            if (!tt::try_hash_insert_probe(rp_vis)) return RPC_S_OUT_OF_MEMORY;
            rp_vis.insert(f);
        } else {
            rp_vis.clear();
        }
        uint32_t id = 1;
        if (fh[0] != FC_RP) { e.align(4); e.get(&id, 4); if (e.err) return e.err; }
        align_size(sizeof(void *));
        if (fh[1] & FC_POINTER_DEREF) size += sizeof(void *);
        void *known = nullptr;
        if (!id || (fh[0] == FC_FP && m->FullPtrXlatTables && tt_NdrFullPointerQueryRefId(m->FullPtrXlatTables, id, 1, &known))) break;
        const uint8_t *target = nullptr;
        if (fh[1] & FC_SIMPLE_POINTER) {
            target = f + 2;
        } else {
            if (!tt_probe_peek_copy(fh + 2, f + 2, 2)) return RPC_S_INVALID_ARG;
            target = f + 2 + rd_s16(fh + 2);
        }
        uint8_t target_fc = 0;
        if (!tt_probe_peek_copy(&target_fc, target, 1)) return RPC_S_INVALID_ARG;
        if (target_fc >= FC_RP && target_fc <= FC_FP) { f = target; continue; }
        if (uint32_t wire = base_wire_size(target_fc)) {
            uint64_t value;
            e.align(wire); e.get(&value, wire);
            if (e.err) return e.err;
            align_size(base_mem_size(target_fc));
            size += base_mem_size(target_fc);
            break;
        }
        if (size > 0x7FFFFFFFu) return RPC_S_OUT_OF_MEMORY;
        m->MemorySize = (ULONG)size;
        return eng_memsize_err(m, target, nullptr);
    }
    if (size > 0x7FFFFFFFu) return RPC_S_OUT_OF_MEMORY;
    m->MemorySize = (ULONG)size;
    return 0;
}
static WINAPI ULONG tt_NdrPointerMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    if (DWORD err = pointer_memsize_err(m, f)) { raise_rpc(err); return 0; }
    ULONG res = 0;
    if (m) (void)tt_probe_peek_copy(&res, &m->MemorySize, sizeof(res));
    return res;
}
static WINAPI void tt_NdrPointerFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { ptr_free_impl(m, mem, f, nullptr); }

/* ================================================================== Structures */

static WINAPI unsigned char *tt_NdrSimpleStructMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrSimpleStructUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrSimpleStructBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    uint8_t fc = 0;
    if (!m || !f || !tt_mem_writable(m, sizeof(*m)) || !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (!fc) return;
    eng_buffersize(m, mem, f, false, false);
}
static WINAPI ULONG tt_NdrSimpleStructMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    uint8_t fc = 0;
    uint8_t *buf = nullptr;
    ULONG mem_sz = 0;
    if (!m || !f || !tt_probe_peek_copy(&buf, &m->Buffer, sizeof(buf)) ||
        !tt_probe_peek_copy(&mem_sz, &m->MemorySize, sizeof(mem_sz)) ||
        !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return 0;
    }
    if (!buf && !fc) return mem_sz;
    return eng_memsize(m, f);
}
static WINAPI void tt_NdrSimpleStructFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrConformantStructMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrConformantStructUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrConformantStructBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrConformantStructMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrConformantStructFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrConformantVaryingStructMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrConformantVaryingStructUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrConformantVaryingStructBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrConformantVaryingStructMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrConformantVaryingStructFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrComplexStructMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrComplexStructUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrComplexStructBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrComplexStructMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrComplexStructFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrHardStructMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrHardStructUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrHardStructBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrHardStructMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrHardStructFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static bool ndr_fmt_is_ptr(const uint8_t *f) { return f && (*f >= FC_RP && *f <= FC_FP); }
static bool ndr_fmt_is_iface(const uint8_t *f) { return f && *f == FC_IP; }

static WINAPI unsigned char *tt_NdrTypeMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    if (!m || !f || !tt_mem_readable(f, 1)) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    return eng_marshal(m, mem, f, ndr_fmt_is_ptr(f), ndr_fmt_is_iface(f));
}
static WINAPI unsigned char *tt_NdrTypeUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma)
{
    if (!m || !pp || !f || !tt_mem_readable(f, 1)) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    return eng_unmarshal(m, pp, f, ma, ndr_fmt_is_ptr(f), ndr_fmt_is_iface(f));
}
static WINAPI void tt_NdrTypeSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    if (!m || !f || !tt_mem_readable(f, 1)) { raise_rpc(RPC_S_INVALID_ARG); return; }
    eng_buffersize(m, mem, f, ndr_fmt_is_ptr(f), ndr_fmt_is_iface(f));
}
static WINAPI void tt_NdrTypeFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    if (!m || !f || !tt_mem_readable(f, 1)) return;
    eng_free(m, mem, f, ndr_fmt_is_ptr(f), ndr_fmt_is_iface(f));
}

static WINAPI void tt_NdrUnmarshallBasetypeInline(MIDL_STUB_MESSAGE_ *m, unsigned char *obj, unsigned char fc)
{
    if (!m || !obj || !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    tt_NdrSimpleTypeUnmarshall(m, obj, fc);
}

static WINAPI unsigned char *tt_NdrUserMarshalSimpleTypeConvert(ULONG *pFlags, unsigned char *pBuffer, unsigned char fc)
{
    /* Real rpcrt4 casts pFlags to USER_MARSHAL_CB* and dereferences pStubMsg->RpcMsg; bare ULONG raises 0xC0000005. */
    if (!pFlags || !tt_mem_readable(pFlags, sizeof(USER_MARSHAL_CB_))) {
        raise_rpc(0xC0000005u);
        return pBuffer;
    }
    USER_MARSHAL_CB_ cb;
    memcpy(&cb, pFlags, sizeof cb);
    if (cb.Signature != 0x55535243u /* 'USRC' USER_MARSHAL_CB_SIGNATURE */ ||
        !cb.pStubMsg || !tt_mem_readable(cb.pStubMsg, sizeof(MIDL_STUB_MESSAGE_)) ||
        !cb.pStubMsg->RpcMsg || !tt_mem_readable(cb.pStubMsg->RpcMsg, sizeof(RPC_MESSAGE_))) {
        raise_rpc(0xC0000005u);
        return pBuffer;
    }
    uint32_t sz = base_wire_size(fc);
    if (!pBuffer || !sz) { raise_rpc(RPC_S_INVALID_ARG); return pBuffer; }
    uintptr_t a = (uintptr_t)pBuffer;
    uintptr_t aligned = (a + sz - 1u) & ~(uintptr_t)(sz - 1u);
    unsigned char *p = (unsigned char *)aligned;
    if (!tt_mem_writable(p, sz)) { raise_rpc(0xC0000005u); return p; }
    ULONG rep = cb.pStubMsg->RpcMsg->DataRepresentation & 0xFFFFu;
    bool big_endian = ((rep & 0x00F0u) == 0x0000u);
    if (big_endian && sz > 1) {
        for (uint32_t i = 0; i < sz / 2; i++) {
            unsigned char t = p[i];
            p[i] = p[sz - 1 - i];
            p[sz - 1 - i] = t;
        }
    }
    return p + sz;
}

static WINAPI unsigned char *tt_NdrpMemoryIncrement(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    if (!m || !f || !tt_mem_readable(f, 1)) return mem;
    Eng e(m, M_MARSHAL);
    uint32_t sz = e.memsize(f);
    if (e.err) return mem;
    return mem + sz;
}

static WINAPI void tt_NdrPartialIgnoreClientBufferSize(MIDL_STUB_MESSAGE_ *m, void *obj)
{
    (void)obj;
    if (!m || !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    uint64_t len = ((uint64_t)m->BufferLength + 3ull) & ~3ull;
    len += 4ull;
    if (len > UINT32_MAX) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
    m->BufferLength = (ULONG)len;
}

static WINAPI void tt_NdrPartialIgnoreClientMarshall(MIDL_STUB_MESSAGE_ *m, void *obj)
{
    if (!m || !tt_mem_writable(m, sizeof(*m)) || !m->Buffer) { raise_rpc(RPC_S_INVALID_ARG); return; }
    uintptr_t cur = ((uintptr_t)m->Buffer + 3u) & ~(uintptr_t)3u;
    uint8_t *dst = (uint8_t *)cur;
    if ((m->BufferEnd && dst + 4 > m->BufferEnd) || !tt_mem_writable(dst, 4)) {
        raise_rpc(RPC_X_BAD_STUB_DATA);
        return;
    }
    ULONG present = obj ? 1u : 0u;
    memcpy(dst, &present, 4);
    m->Buffer = dst + 4;
}

static WINAPI TT_NOSP void tt_NdrPartialIgnoreServerUnmarshall(MIDL_STUB_MESSAGE_ *m, void **pp)
{
    if (!tt::com_clear(pp)) { raise_rpc_ms(RPC_S_INVALID_ARG); return; }
    uint8_t *buf = nullptr, *end = nullptr;
    if (!m || !tt_mem_writable(m, sizeof(*m)) || !tt_probe_peek_copy(&buf, &m->Buffer, sizeof(buf)) || !buf ||
        !tt_probe_peek_copy(&end, &m->BufferEnd, sizeof(end))) return;
    uintptr_t cur = ((uintptr_t)buf + 3u) & ~(uintptr_t)3u;
    if (cur < (uintptr_t)buf || cur > UINTPTR_MAX - 4u) return;
    uint8_t *src = (uint8_t *)cur;
    if (end && src + 4 > end) return;
    ULONG present = 0;
    if (!tt_probe_peek_copy(&present, src, 4)) return;
    uint8_t *next = src + 4;
    if (!tt_probe_poke_copy(&m->Buffer, &next, sizeof(next))) return;
    if (present) (void)tt::com_poke_ptr_ms(pp, (void *)(uintptr_t)present);
}

/* ================================================================== Arrays */

static WINAPI unsigned char *tt_NdrFixedArrayMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrFixedArrayUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrFixedArrayBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    uint8_t fc = 0;
    if (!m || !f || !tt_mem_writable(m, sizeof(*m)) || !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (!fc) return;
    eng_buffersize(m, mem, f, false, false);
}
static WINAPI ULONG tt_NdrFixedArrayMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    uint8_t fc = 0;
    uint8_t *buf = nullptr;
    ULONG mem_sz = 0;
    if (!m || !f || !tt_probe_peek_copy(&buf, &m->Buffer, sizeof(buf)) ||
        !tt_probe_peek_copy(&mem_sz, &m->MemorySize, sizeof(mem_sz)) ||
        !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return 0;
    }
    if (!buf && !fc) return mem_sz;
    return eng_memsize(m, f);
}
static WINAPI void tt_NdrFixedArrayFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrConformantArrayMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrConformantArrayUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma)
{
    if (!m || !pp || !f || !tt_mem_writable(m, sizeof(*m)) ||
        !tt_mem_writable(pp, sizeof(*pp)) || !tt_mem_readable(f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    unsigned char *cur_pp = nullptr;
    uint8_t fc = 0;
    if (!tt_probe_peek_copy(&cur_pp, pp, sizeof(cur_pp)) || !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    if (m->Buffer && !m->IsClient && !cur_pp && !ma && !m->StackTop && fc == FC_CARRAY) {
        DWORD err = 0;
        {
            BufferEndGuard bg(m);
            Eng e(m, M_UNMARSHAL);
            uint8_t hdr[4] = {};
            const uint8_t *pp_loc = f + 4 + e.corr_len();
            uint8_t pp_tag = 0;
            if (!tt_probe_peek_copy(hdr, f, sizeof(hdr)) || !tt_probe_peek_copy(&pp_tag, pp_loc, 1)) {
                err = RPC_S_INVALID_ARG;
            } else if (pp_tag != FC_PP) {
                uint32_t al = hdr[1] + 1u, esize = rd_u16(hdr + 2), count = 0;
                e.align(4);
                e.get(&count, 4);
                if (!e.err) e.align(al);
                if (!e.err && e.count_fits(count, esize)) {
                    unsigned char *out_buf = m->Buffer;
                    unsigned char *next_buf = out_buf + (size_t)count * esize;
                    if (!tt_mem_writable(pp, sizeof(*pp)) || !tt_probe_poke_copy(pp, &out_buf, sizeof(out_buf)) ||
                        !tt_probe_poke_copy(&m->Buffer, &next_buf, sizeof(next_buf))) {
                        err = RPC_S_INVALID_ARG;
                    } else {
                        return nullptr;
                    }
                } else {
                    err = e.err ? e.err : RPC_X_BAD_STUB_DATA;
                }
            }
        }
        if (err) { raise_rpc(err); return nullptr; }
    }
    return eng_unmarshal(m, pp, f, ma, false, false);
}
static WINAPI void tt_NdrConformantArrayBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrConformantArrayMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrConformantArrayFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrConformantVaryingArrayMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrConformantVaryingArrayUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrConformantVaryingArrayBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrConformantVaryingArrayMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrConformantVaryingArrayFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrVaryingArrayMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrVaryingArrayUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrVaryingArrayBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrVaryingArrayMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrVaryingArrayFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrComplexArrayMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrComplexArrayUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrComplexArrayBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrComplexArrayMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrComplexArrayFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

/* ================================================================== Strings */

static WINAPI unsigned char *tt_NdrConformantStringMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrConformantStringUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrConformantStringBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrConformantStringMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }

static WINAPI unsigned char *tt_NdrNonConformantStringMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrNonConformantStringUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma)
{
    if (!m || !pp || !f || !tt_mem_writable(m, sizeof(*m)) ||
        !tt_mem_writable(pp, sizeof(*pp)) || !tt_mem_readable(f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    unsigned char *cur = nullptr;
    if (!tt_probe_peek_copy(&cur, pp, sizeof(cur))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    /* Windows reuses an existing caller buffer for non-conformant strings even when fMustAlloc is set */
    return eng_unmarshal(m, pp, f, cur ? 0 : ma, false, false);
}
static WINAPI void tt_NdrNonConformantStringBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrNonConformantStringMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }

/* ================================================================== Unions */

static WINAPI unsigned char *tt_NdrEncapsulatedUnionMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrEncapsulatedUnionUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrEncapsulatedUnionBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrEncapsulatedUnionMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrEncapsulatedUnionFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrNonEncapsulatedUnionMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrNonEncapsulatedUnionUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrNonEncapsulatedUnionBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrNonEncapsulatedUnionMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrNonEncapsulatedUnionFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

/* ================================================================== ByteCount / UserMarshal / Interface / Range */

static WINAPI unsigned char *tt_NdrByteCountPointerMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrByteCountPointerUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrByteCountPointerBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    uint8_t fc = 0;
    if (!m || !f || !tt_mem_writable(m, sizeof(*m)) || !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (!fc) return;
    eng_buffersize(m, mem, f, false, false);
}
static WINAPI void tt_NdrByteCountPointerFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrUserMarshalMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrUserMarshalUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrUserMarshalBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrUserMarshalMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    uint8_t fc = 0;
    uint8_t *buf = nullptr;
    ULONG mem_sz = 0;
    if (!m || !f || !tt_probe_peek_copy(&buf, &m->Buffer, sizeof(buf)) ||
        !tt_probe_peek_copy(&mem_sz, &m->MemorySize, sizeof(mem_sz)) ||
        !tt_probe_peek_copy(&fc, f, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return 0;
    }
    if (!buf && fc != FC_USER_MARSHAL) return mem_sz;
    return eng_memsize(m, f);
}
static WINAPI void tt_NdrUserMarshalFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrInterfacePointerMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, true); }
static WINAPI unsigned char *tt_NdrInterfacePointerUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, true); }
static WINAPI void tt_NdrInterfacePointerBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, true); }
static WINAPI ULONG tt_NdrInterfacePointerMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrInterfacePointerFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, true); }

static WINAPI unsigned char *tt_NdrRangeUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }

/* ================================================================== Xmit / RepAs */

struct XmitCleanup {
    MIDL_STUB_MESSAGE_ *m;
    const XMIT_ROUTINE_QUINTUPLE_ *q;
    unsigned char **pp;
    unsigned char *orig;
    unsigned char *allocated;
    unsigned char *xmit;
    bool free_xmit;
};
static void xmit_free_mem(MIDL_STUB_MESSAGE_ *m, void *p)
{
    if (!p) return;
    if (m && m->pfnFree) {
        if (tt_code_callable((const void *)m->pfnFree)) { tt::AppCall app; m->pfnFree(p); }
    } else {
        tt_heap_free(p);
    }
}
static void xmit_cleanup_unwind(void *raw)
{
    if (!raw) return;
    XmitCleanup c = *(XmitCleanup *)raw;
    delete (XmitCleanup *)raw;
    if (c.free_xmit) {
        if (c.xmit) c.m->pTransmitType = c.xmit;
        if (c.q && c.q->pfnFreeXmit && tt_code_callable((const void *)c.q->pfnFreeXmit)) {
            tt::AppCall app;
            c.q->pfnFreeXmit(c.m);
        } else if (c.xmit) {
            xmit_free_mem(c.m, c.xmit);
        }
        c.m->pTransmitType = nullptr;
    }
    if (c.allocated) {
        if (c.pp) *c.pp = c.orig;
        xmit_free_mem(c.m, c.allocated);
    }
}

static WINAPI unsigned char *tt_NdrXmitOrRepAsMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    if (!m || !f) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    const uint8_t *xf = nullptr;
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, &xf);
    if (!q || !q->pfnTranslateToXmit || !tt_code_callable((const void *)q->pfnTranslateToXmit)) {
        raise_rpc(RPC_S_INTERNAL_ERROR);
        return nullptr;
    }
    m->pPresentedType = mem;
    m->pTransmitType = nullptr;
    { tt::AppCall app; q->pfnTranslateToXmit(m); }
    auto *cu = new (std::nothrow) XmitCleanup{ m, q, nullptr, nullptr, nullptr, nullptr, true };
    tt::UnwindUndo undo(cu, xmit_cleanup_unwind);
    DWORD err = eng_marshal_err(m, m->pTransmitType, xf, false, false);
    undo.end();
    delete cu;
    if (q->pfnFreeXmit && tt_code_callable((const void *)q->pfnFreeXmit)) {
        tt::AppCall app;
        q->pfnFreeXmit(m);
    }
    m->pTransmitType = nullptr;
    if (err) raise_rpc(err);
    return nullptr;
}
static WINAPI unsigned char *tt_NdrXmitOrRepAsUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma)
{
    if (!m || !pp || !f) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    const uint8_t *xf = nullptr;
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, &xf);
    if (!q || !q->pfnTranslateFromXmit || !tt_code_callable((const void *)q->pfnTranslateFromXmit)) {
        raise_rpc(RPC_S_INTERNAL_ERROR);
        return nullptr;
    }
    uint16_t pres_sz = rd_u16(f + 4);
    unsigned char *allocated = nullptr;
    unsigned char *orig = *pp;
    if (ma || !*pp) {
        if (m->pfnAllocate) {
            if (!tt_code_callable((const void *)m->pfnAllocate)) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
            tt::AppCall app;
            allocated = (unsigned char *)m->pfnAllocate(pres_sz ? pres_sz : 1);
        } else {
            allocated = (unsigned char *)tt_heap_alloc(pres_sz ? pres_sz : 1, true);
        }
        if (!allocated) { raise_rpc(RPC_S_OUT_OF_MEMORY); return nullptr; }
        memset(allocated, 0, pres_sz);
        *pp = allocated;
    }
    auto *cu = new (std::nothrow) XmitCleanup{ m, q, pp, orig, allocated, nullptr, false };
    tt::UnwindUndo undo(cu, xmit_cleanup_unwind);
    unsigned char *xmit = nullptr;
    DWORD err = eng_unmarshal_err(m, &xmit, xf, 1, false, false);
    if (err) {
        undo.end();
        delete cu;
        if (allocated) {
            *pp = orig;
            xmit_free_mem(m, allocated);
        }
        raise_rpc(err);
        return nullptr;
    }
    if (cu) { cu->xmit = xmit; cu->free_xmit = true; }
    m->pPresentedType = *pp;
    m->pTransmitType = xmit;
    { tt::AppCall app; q->pfnTranslateFromXmit(m); }
    undo.end();
    delete cu;
    if (q->pfnFreeXmit && tt_code_callable((const void *)q->pfnFreeXmit)) {
        tt::AppCall app;
        q->pfnFreeXmit(m);
    } else if (xmit) {
        xmit_free_mem(m, xmit);
    }
    m->pTransmitType = nullptr;
    return nullptr;
}
static WINAPI void tt_NdrXmitOrRepAsBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    if (!m || !f) { raise_rpc(RPC_S_INVALID_ARG); return; }
    const uint8_t *xf = nullptr;
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, &xf);
    if (!q || !q->pfnTranslateToXmit || !tt_code_callable((const void *)q->pfnTranslateToXmit)) {
        raise_rpc(RPC_S_INTERNAL_ERROR);
        return;
    }
    m->pPresentedType = mem;
    m->pTransmitType = nullptr;
    { tt::AppCall app; q->pfnTranslateToXmit(m); }
    auto *cu = new (std::nothrow) XmitCleanup{ m, q, nullptr, nullptr, nullptr, nullptr, true };
    tt::UnwindUndo undo(cu, xmit_cleanup_unwind);
    DWORD err = eng_buffersize_err(m, m->pTransmitType, xf, false, false);
    undo.end();
    delete cu;
    if (q->pfnFreeXmit && tt_code_callable((const void *)q->pfnFreeXmit)) {
        tt::AppCall app;
        q->pfnFreeXmit(m);
    }
    m->pTransmitType = nullptr;
    if (err) raise_rpc(err);
}
static WINAPI ULONG tt_NdrXmitOrRepAsMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    if (!m || !f) { raise_rpc(RPC_S_INVALID_ARG); return 0; }
    if (!m->Buffer && *f != FC_TRANSMIT_AS && *f != FC_REPRESENT_AS) return m->MemorySize;
    const uint8_t *xf = f + 8 + rd_s16(f + 8);
    uint16_t pres_sz = rd_u16(f + 4);
    ULONG sz = 0;
    DWORD err = eng_memsize_err(m, xf, &sz);
    if (err) { raise_rpc(err); return m->MemorySize; }
    if ((uint64_t)m->MemorySize + (uint64_t)pres_sz > 0x7FFFFFFFu) { raise_rpc(RPC_S_OUT_OF_MEMORY); return m->MemorySize; }
    m->MemorySize += pres_sz;
    return m->MemorySize;
}
static WINAPI void tt_NdrXmitOrRepAsFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    if (!m || !f) return;
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, nullptr);
    if (q && q->pfnFreeInst && mem && tt_code_callable((const void *)q->pfnFreeInst)) {
        m->pPresentedType = mem;
        tt::AppCall app;
        q->pfnFreeInst(m);
    }
}

/* ================================================================== Full Pointer Xlat Tables */

static WINAPI void *tt_NdrFullPointerXlatInit(ULONG num_ptrs, ULONG xlat_side)
{
    (void)num_ptrs;
    FullPtrXlatImpl *t = new (std::nothrow) FullPtrXlatImpl;
    if (!t) return nullptr;
    t->ref_to_ptr_table = &t->by_id;
    t->ptr_to_ref_table = &t->by_ptr;
    t->next_ref_id = 1;
    t->xlat_side = xlat_side;
    t->magic = FPXLAT_MAGIC;
    bool ok;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if ((ok = tt::try_hash_insert_probe(g_live_fpxlat))) g_live_fpxlat.insert(t);
    }
    if (!ok) { delete t; return nullptr; }
    return t;
}
static WINAPI void tt_NdrFullPointerXlatFree(void *tables)
{
    if (!tables) return;
    FullPtrXlatImpl *t = nullptr;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        auto it = g_live_fpxlat.find(tables);
        if (it == g_live_fpxlat.end()) return;
        g_live_fpxlat.erase(it);
        t = (FullPtrXlatImpl *)tables;
        t->magic = 0;
    }
    delete t;
}
static WINAPI int tt_NdrFullPointerQueryPointer(void *tables, void *ptr, unsigned char query_type, ULONG *ref_id)
{
    if (ref_id && !tt_mem_writable(ref_id, sizeof(*ref_id))) return 1;
    ULONG out_id = 0;
    int ret = 1;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        FullPtrXlatImpl *t = fpxlat_locked(tables);
        if (t && ptr) {
            auto it = t->by_ptr.find(ptr);
            if (it != t->by_ptr.end()) {
                out_id = it->second.ref_id;
                ret = (it->second.state & query_type) != 0;
                it->second.state |= query_type;
                auto jt = t->by_id.find(it->second.ref_id);
                if (jt != t->by_id.end()) jt->second.state = it->second.state;
            } else {
                size_t need = 0;
                if (!tt::hash_insert_probe_bytes(t->by_ptr, &need) || !tt::hash_insert_probe_bytes(t->by_id, &need, need) ||
                    !tt::try_alloc_probe(need)) {
                    oom = true;
                } else {
                    ULONG id = t->next_ref_id++;
                    if (!id) id = t->next_ref_id++;
                    FullPtrEntry ent = { ptr, id, query_type };
                    t->by_ptr[ptr] = ent;
                    t->by_id[id] = ent;
                    out_id = id;
                    ret = 0;
                }
            }
        }
    }
    if (oom) raise_rpc(RPC_S_OUT_OF_MEMORY);
    if (ref_id && !tt_poke_copy(ref_id, &out_id, sizeof out_id)) return 1;
    return ret;
}
static WINAPI int tt_NdrFullPointerQueryRefId(void *tables, ULONG ref_id, unsigned char query_type, void **pp)
{
    if (pp && !tt_mem_writable(pp, sizeof(*pp))) return 1;
    void *out_p = nullptr;
    int ret = 1;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        FullPtrXlatImpl *t = fpxlat_locked(tables);
        if (t && ref_id) {
            auto it = t->by_id.find(ref_id);
            if (it != t->by_id.end()) {
                out_p = it->second.ptr;
                ret = (it->second.state & query_type) != 0;
                it->second.state |= query_type;
                auto jt = it->second.ptr ? t->by_ptr.find(it->second.ptr) : t->by_ptr.end();
                if (jt != t->by_ptr.end()) jt->second.state = it->second.state;
            } else if (!tt::try_hash_insert_probe(t->by_id)) {
                oom = true;
            } else {
                FullPtrEntry ent = { nullptr, ref_id, query_type };
                t->by_id[ref_id] = ent;
                if (ref_id >= t->next_ref_id) t->next_ref_id = ref_id + 1;
                ret = 0;
            }
        }
    }
    if (oom) raise_rpc(RPC_S_OUT_OF_MEMORY);
    if (pp && !tt_poke_copy(pp, &out_p, sizeof out_p)) return 1;
    return ret;
}
static WINAPI void tt_NdrFullPointerInsertRefId(void *tables, ULONG ref_id, void *ptr)
{
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        FullPtrXlatImpl *t = fpxlat_locked(tables);
        if (!t || !ref_id) return;
        uint8_t st = 0;
        auto it = t->by_id.find(ref_id);
        if (it != t->by_id.end()) st = it->second.state;
        size_t need = 0;
        if (tt::hash_insert_probe_bytes(t->by_id, &need) && (!ptr || tt::hash_insert_probe_bytes(t->by_ptr, &need, need)) &&
            tt::try_alloc_probe(need)) {
            FullPtrEntry ent = { ptr, ref_id, st };
            t->by_id[ref_id] = ent;
            if (ptr) t->by_ptr[ptr] = ent;
            if (ref_id >= t->next_ref_id) t->next_ref_id = ref_id + 1;
            return;
        }
    }
    raise_rpc(RPC_S_OUT_OF_MEMORY);
}
static WINAPI int tt_NdrFullPointerFree(void *tables, void *ptr)
{
    tt::ScopedLock l(g_ndr_handles_lock);
    FullPtrXlatImpl *t = fpxlat_locked(tables);
    if (!t || !ptr) return 0;
    auto it = t->by_ptr.find(ptr);
    if (it == t->by_ptr.end()) return 1;
    if (it->second.state & 0x20 /* FULL_POINTER_FREED */) return 0;
    it->second.state |= 0x20;
    auto jt = t->by_id.find(it->second.ref_id);
    if (jt != t->by_id.end()) jt->second.state |= 0x20;
    return 1;
}
namespace ndr {
int fp_query_ptr(void *tables, void *ptr, uint8_t query_type, ULONG *ref_id) { return tt_NdrFullPointerQueryPointer(tables, ptr, query_type, ref_id); }
int fp_query_refid(void *tables, ULONG ref_id, uint8_t query_type, void **pp) { return tt_NdrFullPointerQueryRefId(tables, ref_id, query_type, pp); }
void fp_insert_refid(void *tables, ULONG ref_id, void *ptr) { tt_NdrFullPointerInsertRefId(tables, ref_id, ptr); }
int fp_free(void *tables, void *ptr) { return tt_NdrFullPointerFree(tables, ptr); }
}

/* ================================================================== Context Handles */

static WINAPI void tt_NdrContextHandleSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    (void)mem; (void)f;
    if (!m || !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    if (m->BufferLength > 0x7FFFFFFFu - 23u) { raise_rpc(RPC_S_OUT_OF_MEMORY); return; }
    m->BufferLength = (m->BufferLength + 3u) & ~3u;
    m->BufferLength += 20;
}
static WINAPI NDR_SCONTEXT_ *tt_NdrContextHandleInitialize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    (void)m; (void)f;
    uint8_t zero[20] = {};
    DWORD st = 0;
    NDR_SCONTEXT_ *s = tt_rpc_sctx_unmarshal(zero, false, &st);
    if (!s) {
        /* Allocate real SCtx matching delete in tt_rpc_sctx_marshal */
        s = tt_rpc_sctx_alloc_standalone();
        if (!s) raise_rpc(RPC_S_OUT_OF_MEMORY);
    }
    return s;
}
static WINAPI void tt_NDRCContextMarshall(void *cctx, void *buff)
{
    if (!buff || !tt_mem_writable(buff, 20)) { raise_rpc(RPC_S_INVALID_ARG); return; }
    tt_rpc_cctx_marshal(cctx, (uint8_t *)buff);
}
static WINAPI void tt_NDRCContextUnmarshall(void **cctx, void *binding, void *buff, ULONG data_rep)
{
    (void)data_rep;
    if (!cctx || !buff || !tt_mem_writable(cctx, sizeof(*cctx)) || !tt_mem_readable(buff, 20)) { raise_rpc(RPC_S_INVALID_ARG); return; }
    DWORD st = tt_rpc_cctx_unmarshal(cctx, binding, (const uint8_t *)buff);
    if (st) raise_rpc(st);
}
static WINAPI void tt_NDRSContextMarshall2(void *binding, NDR_SCONTEXT_ *sctx, void *buff, void (WINAPI *rundown)(void *), void *guard, ULONG flags)
{
    (void)binding; (void)guard; (void)flags;
    if (!buff || !tt_mem_writable(buff, 20)) { raise_rpc(RPC_S_INVALID_ARG); return; }
    if (!sctx) { memset(buff, 0, 20); return; }
    tt_rpc_sctx_marshal(sctx, (uint8_t *)buff, rundown);
}
static WINAPI void tt_NDRSContextMarshallEx(void *binding, NDR_SCONTEXT_ *sctx, void *buff, void (WINAPI *rundown)(void *))
{
    tt_NDRSContextMarshall2(binding, sctx, buff, rundown, nullptr, 0);
}
static WINAPI void tt_NDRSContextMarshall(NDR_SCONTEXT_ *sctx, void *buff, void (WINAPI *rundown)(void *))
{
    tt_NDRSContextMarshall2(nullptr, sctx, buff, rundown, nullptr, 0);
}
extern NDR_SCONTEXT_ *tt_rpc_sctx_unmarshal_ex(const uint8_t *wire20, bool in, DWORD *status, uint32_t flags);
extern DWORD tt_rpc_async_dispatch(void *as, const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame, bool varargs);

static WINAPI NDR_SCONTEXT_ *tt_NDRSContextUnmarshall2(void *binding, void *buff, ULONG data_rep, void *guard, ULONG flags)
{
    (void)binding; (void)data_rep; (void)guard;
    if (buff && !tt_mem_readable(buff, 20)) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    uint8_t zero[20] = {};
    DWORD st = 0;
    uint32_t ctx_flags = ((flags & 0x20000000u) ? 0x04u : 0u) | ((flags & 0x10000000u) ? 0x02u : 0u);
    NDR_SCONTEXT_ *s = tt_rpc_sctx_unmarshal_ex(buff ? (const uint8_t *)buff : zero, buff != nullptr, &st, ctx_flags);
    if (!s && st) raise_rpc(st);
    return s;
}
static WINAPI NDR_SCONTEXT_ *tt_NDRSContextUnmarshallEx(void *binding, void *buff, ULONG data_rep)
{
    return tt_NDRSContextUnmarshall2(binding, buff, data_rep, nullptr, 0);
}
static WINAPI NDR_SCONTEXT_ *tt_NDRSContextUnmarshall(void *buff, ULONG data_rep)
{
    return tt_NDRSContextUnmarshall2(nullptr, buff, data_rep, nullptr, 0);
}
static WINAPI void tt_NdrClientContextMarshall(MIDL_STUB_MESSAGE_ *m, void *ctx, int fcheck)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    if (fcheck && !ctx) { raise_rpc(RPC_X_SS_IN_NULL_CONTEXT); return; }
    uint8_t *al = nullptr, *cur = nullptr;
    if (!ctx_buf_advance_check(m, &al, &cur) || !tt_mem_writable(cur, (size_t)(al - cur) + 20u)) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
    if (al > cur) memset(cur, 0, (size_t)(al - cur));
    tt_rpc_cctx_marshal(ctx, al);
    m->Buffer = al + 20;
}
static WINAPI void tt_NdrClientContextUnmarshall(MIDL_STUB_MESSAGE_ *m, void **pctx, void *bind)
{
    if (!m || !pctx || !tt_mem_writable(m, sizeof(*m)) || !tt_mem_writable(pctx, sizeof(*pctx))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    uint8_t *al = nullptr;
    if (!ctx_buf_advance_check(m, &al) || !tt_mem_readable(al, 20)) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
    DWORD st = tt_rpc_cctx_unmarshal(pctx, bind, al);
    m->Buffer = al + 20;
    if (st) raise_rpc(st);
}
static WINAPI void tt_NdrServerContextMarshall(MIDL_STUB_MESSAGE_ *m, NDR_SCONTEXT_ *sctx, void (WINAPI *rundown)(void *))
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    uint8_t *al = nullptr, *cur = nullptr;
    if (!ctx_buf_advance_check(m, &al, &cur) || !tt_mem_writable(cur, (size_t)(al - cur) + 20u)) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
    if (al > cur) memset(cur, 0, (size_t)(al - cur));
    tt_NDRSContextMarshall(sctx, al, rundown);
    m->Buffer = al + 20;
}
static WINAPI void tt_NdrServerContextNewMarshall(MIDL_STUB_MESSAGE_ *m, NDR_SCONTEXT_ *sctx, void (WINAPI *rundown)(void *), const uint8_t *f)
{
    (void)f;
    tt_NdrServerContextMarshall(m, sctx, rundown);
}
static WINAPI NDR_SCONTEXT_ *tt_NdrServerContextUnmarshall(MIDL_STUB_MESSAGE_ *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    uint8_t *al = nullptr;
    if (!ctx_buf_advance_check(m, &al) || !tt_mem_readable(al, 20)) { raise_rpc(RPC_X_BAD_STUB_DATA); return nullptr; }
    ULONG data_rep = (m->RpcMsg && tt_mem_readable(m->RpcMsg, sizeof(*m->RpcMsg))) ? m->RpcMsg->DataRepresentation : 0x10;
    NDR_SCONTEXT_ *s = tt_NDRSContextUnmarshall(al, data_rep);
    m->Buffer = al + 20;
    return s;
}
static WINAPI NDR_SCONTEXT_ *tt_NdrServerContextNewUnmarshall(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    uint8_t *al = nullptr;
    if (!ctx_buf_advance_check(m, &al) || !tt_mem_readable(al, 20)) { raise_rpc(RPC_X_BAD_STUB_DATA); return nullptr; }
    ULONG uflags = 0;
    if (f && tt_mem_readable(f, 2)) {
        uint8_t cf = f[1];
        if (cf & 0x04u) uflags |= 0x20000000u;   /* NDR_CONTEXT_HANDLE_NOSERIALIZE */
        if (cf & 0x02u) uflags |= 0x10000000u;   /* NDR_CONTEXT_HANDLE_SERIALIZE */
    }
    ULONG data_rep = (m->RpcMsg && tt_mem_readable(m->RpcMsg, sizeof(*m->RpcMsg))) ? m->RpcMsg->DataRepresentation : 0x10;
    NDR_SCONTEXT_ *s = tt_NDRSContextUnmarshall2(nullptr, al, data_rep, nullptr, uflags);
    m->Buffer = al + 20;
    return s;
}

/* ================================================================== NDR Pickling / Serialization (Mes*) */

static WINAPI LONG tt_MesHandleFree(void *handle);
static LONG publish_mes(MesHandle *h, void **phandle, ULONG *encoded_size = nullptr, uint32_t prev_es = 0)
{
    if (!register_mes(h)) {
        delete h;
        tt_poke(phandle, (void *)nullptr);
        if (encoded_size) (void)tt_poke(encoded_size, (ULONG)prev_es);
        return RPC_S_OUT_OF_MEMORY;
    }
    if (!tt_poke(phandle, (void *)h)) {
        tt_MesHandleFree(h);
        if (encoded_size) (void)tt_poke(encoded_size, (ULONG)prev_es);
        return RPC_S_INVALID_ARG;
    }
    return RPC_S_OK;
}
static WINAPI LONG tt_MesEncodeIncrementalHandleCreate(void *state, MIDL_ES_ALLOC_ alloc_fn, MIDL_ES_WRITE_ write_fn, void **phandle)
{
    if (!phandle || !alloc_fn || !write_fn || !tt_mem_writable(phandle, sizeof *phandle)) return RPC_S_INVALID_ARG;
    MesHandle *h = new (std::nothrow) MesHandle{};
    if (!h) { tt_poke(phandle, (void *)nullptr); return RPC_S_OUT_OF_MEMORY; }
    h->magic = MES_MAGIC;
    h->style = MES_INCREMENTAL_HANDLE_;
    h->opcode = MES_ENCODE_;
    h->user_state = state;
    h->alloc_fn = alloc_fn;
    h->write_fn = write_fn;
    return publish_mes(h, phandle);
}
static WINAPI LONG tt_MesDecodeIncrementalHandleCreate(void *state, MIDL_ES_READ_ read_fn, void **phandle)
{
    if (!phandle || !read_fn || !tt_mem_writable(phandle, sizeof *phandle)) return RPC_S_INVALID_ARG;
    MesHandle *h = new (std::nothrow) MesHandle{};
    if (!h) { tt_poke(phandle, (void *)nullptr); return RPC_S_OUT_OF_MEMORY; }
    h->magic = MES_MAGIC;
    h->style = MES_INCREMENTAL_HANDLE_;
    h->opcode = MES_DECODE_;
    h->user_state = state;
    h->read_fn = read_fn;
    return publish_mes(h, phandle);
}
static WINAPI LONG tt_MesIncrementalHandleReset(void *handle, void *state, MIDL_ES_ALLOC_ alloc_fn, MIDL_ES_WRITE_ write_fn, MIDL_ES_READ_ read_fn, ULONG opcode)
{
    if (opcode > MES_ENCODE_NDR64_) return RPC_S_INVALID_ARG;
    MesRef h(handle);
    if (!h) return RPC_S_INVALID_ARG;
    tt::SysvScopedLock l(g_ndr_handles_lock);
    if (h->closed.load(std::memory_order_acquire) || h->style != MES_INCREMENTAL_HANDLE_) return RPC_S_INVALID_ARG;
    h->user_state = state;
    if (alloc_fn) h->alloc_fn = alloc_fn;
    if (write_fn) h->write_fn = write_fn;
    if (read_fn) h->read_fn = read_fn;
    h->opcode = opcode;
    h->decode_pos = 0;
    h->header_done = false;
    return RPC_S_OK;
}
static WINAPI LONG tt_MesEncodeFixedBufferHandleCreate(char *buf, ULONG buf_size, ULONG *encoded_size, void **phandle)
{
    if (!phandle || !buf) return RPC_S_INVALID_ARG;
    if ((uintptr_t)buf & 7u) return 1784 /* RPC_X_INVALID_BUFFER */;
    if (!encoded_size || buf_size < 16) return RPC_S_INVALID_ARG;
    if (!tt_mem_writable(phandle, sizeof *phandle) || !tt_mem_writable(encoded_size, sizeof *encoded_size)) return RPC_S_INVALID_ARG;
    uint32_t prev_es = 0;
    if (!tt_peek_u32(encoded_size, &prev_es)) return RPC_S_INVALID_ARG;
    MesHandle *h = new (std::nothrow) MesHandle{};
    if (!h) { tt_poke(phandle, (void *)nullptr); return RPC_S_OUT_OF_MEMORY; }
    h->magic = MES_MAGIC;
    h->style = MES_FIXED_BUFFER_HANDLE_;
    h->opcode = MES_ENCODE_;
    h->fixed_buf = buf;
    h->buf_size = buf_size;
    h->encoded_size = encoded_size;
    if (!tt_poke(encoded_size, (ULONG)0)) { delete h; return RPC_S_INVALID_ARG; }
    return publish_mes(h, phandle, encoded_size, prev_es);
}
static WINAPI LONG tt_MesEncodeDynBufferHandleCreate(char **pbuf, ULONG *encoded_size, void **phandle)
{
    if (!phandle || !pbuf || !encoded_size) return RPC_S_INVALID_ARG;
    if (!tt_mem_writable(phandle, sizeof *phandle) || !tt_mem_writable(encoded_size, sizeof *encoded_size)) return RPC_S_INVALID_ARG;
    uint32_t prev_es = 0;
    if (!tt_peek_u32(encoded_size, &prev_es)) return RPC_S_INVALID_ARG;
    MesHandle *h = new (std::nothrow) MesHandle{};
    if (!h) { tt_poke(phandle, (void *)nullptr); return RPC_S_OUT_OF_MEMORY; }
    h->magic = MES_MAGIC;
    h->style = MES_DYNAMIC_BUFFER_HANDLE_;
    h->opcode = MES_ENCODE_;
    h->dyn_buf = pbuf;
    h->encoded_size = encoded_size;
    if (!tt_poke(encoded_size, (ULONG)0)) { delete h; return RPC_S_INVALID_ARG; }
    return publish_mes(h, phandle, encoded_size, prev_es);
}
static WINAPI LONG tt_MesDecodeBufferHandleCreate(char *buf, ULONG buf_size, void **phandle)
{
    if (!phandle || !buf || buf_size < 8u || (buf_size & 7u)) return RPC_S_INVALID_ARG;
    if ((uintptr_t)buf & 7u) return 1784 /* RPC_X_INVALID_BUFFER */;
    if (!tt_mem_writable(phandle, sizeof *phandle)) return RPC_S_INVALID_ARG;
    MesHandle *h = new (std::nothrow) MesHandle{};
    if (!h) { tt_poke(phandle, (void *)nullptr); return RPC_S_OUT_OF_MEMORY; }
    h->magic = MES_MAGIC;
    h->style = MES_FIXED_BUFFER_HANDLE_;
    h->opcode = MES_DECODE_;
    h->fixed_buf = buf;
    h->buf_size = buf_size;
    return publish_mes(h, phandle);
}
static WINAPI LONG tt_MesBufferHandleReset(void *handle, ULONG style, ULONG opcode, char **pbuf, ULONG buf_size, ULONG *encoded_size)
{
    if (opcode > MES_ENCODE_NDR64_) return RPC_S_INVALID_ARG;
    if (style != MES_FIXED_BUFFER_HANDLE_ && style != MES_DYNAMIC_BUFFER_HANDLE_) return RPC_S_INVALID_ARG;
    char *fixed = nullptr;
    if (style == MES_FIXED_BUFFER_HANDLE_) {
        void *tmp = nullptr;
        if (!pbuf || !tt_peek_ptr(pbuf, &tmp) || !tmp) return RPC_S_INVALID_ARG;
        if ((uintptr_t)tmp & 7u) return 1784 /* RPC_X_INVALID_BUFFER */;
        fixed = (char *)tmp;
    } else {
        if (!pbuf || !encoded_size) return RPC_S_INVALID_ARG;
    }
    if (encoded_size && opcode != MES_DECODE_ && !tt_mem_writable(encoded_size, sizeof(*encoded_size)))
        return RPC_S_INVALID_ARG;
    MesRef h(handle);
    if (!h) return RPC_S_INVALID_ARG;
    struct MesSnap {
        ULONG style, opcode, buf_size;
        ULONG *encoded_size;
        size_t decode_pos;
        bool header_done;
        char *fixed_buf;
        char **dyn_buf;
    } prev{};
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
        prev = { h->style, h->opcode, h->buf_size, h->encoded_size, h->decode_pos, h->header_done, h->fixed_buf, h->dyn_buf };
        h->style = style;
        h->opcode = opcode;
        h->buf_size = buf_size;
        h->encoded_size = encoded_size;
        h->decode_pos = 0;
        h->header_done = false;
        if (style == MES_FIXED_BUFFER_HANDLE_) {
            h->fixed_buf = fixed;
            h->dyn_buf = nullptr;
        } else {
            h->dyn_buf = pbuf;
            h->fixed_buf = nullptr;
        }
    }
    if (encoded_size && opcode != MES_DECODE_) {
        ULONG z = 0;
        if (!tt_poke(encoded_size, z)) {
            tt::SysvScopedLock l(g_ndr_handles_lock);
            if (!h->closed.load(std::memory_order_acquire)) {
                h->style = prev.style;
                h->opcode = prev.opcode;
                h->buf_size = prev.buf_size;
                h->encoded_size = prev.encoded_size;
                h->decode_pos = prev.decode_pos;
                h->header_done = prev.header_done;
                h->fixed_buf = prev.fixed_buf;
                h->dyn_buf = prev.dyn_buf;
            }
            return RPC_S_INVALID_ARG;
        }
    }
    return RPC_S_OK;
}
static WINAPI LONG tt_MesHandleFree(void *handle)
{
    if (!handle) return RPC_S_OK;
    MesHandle *h = nullptr;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        auto it = g_live_mes.find(handle);
        if (it == g_live_mes.end()) return RPC_S_OK;
        g_live_mes.erase(it);
        h = (MesHandle *)handle;
        h->magic = 0;
        h->closed.store(true, std::memory_order_release);
    }
    mes_release(h);
    return RPC_S_OK;
}

static void init_mes_stub_msg(MIDL_STUB_MESSAGE_ &sm, RPC_MESSAGE_ &rm, const MIDL_STUB_DESC_ *desc, bool is_client)
{
    memset(&sm, 0, sizeof sm);
    memset(&rm, 0, sizeof rm);
    rm.DataRepresentation = 0x00000010u; /* NDR_LOCAL_DATA_REPRESENTATION */
    sm.RpcMsg = &rm;
    sm.StubDesc = desc;
    sm.pfnAllocate = desc ? desc->pfnAllocate : nullptr;
    sm.pfnFree = desc ? desc->pfnFree : nullptr;
    sm.IsClient = is_client ? 1 : 0;
}

struct MesDynUndo {
    char *buf;
    void (WINAPI *pfnFree)(void *);
};
static void free_mes_dyn(char *buf, void (WINAPI *pfnFree)(void *))
{
    if (!buf) return;
    if (pfnFree && tt_code_callable((const void *)pfnFree)) { tt::AppCall app; pfnFree(buf); }
    else if (!pfnFree) tt_heap_free(buf);
}
static void unwind_free_mes_dyn(void *p)
{
    auto *u = (MesDynUndo *)p;
    if (!u) return;
    if (!tt_unwind_ending && u->buf) free_mes_dyn(u->buf, u->pfnFree);
    delete u;
}

static WINAPI DWORD mes_encode_one(MesHandle *h, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, const void *obj)
{
    MIDL_STUB_MESSAGE_ sm;
    RPC_MESSAGE_ rm;
    init_mes_stub_msg(sm, rm, desc, true);
    DWORD err = eng_buffersize_err(&sm, (unsigned char *)obj, fmt, false, false);
    if (err) return err;
    DWORD style = 0;
    bool header_done = false;
    char *fixed_buf = nullptr;
    char **dyn_buf = nullptr;
    ULONG buf_size = 0;
    ULONG *encoded_size = nullptr;
    void *user_state = nullptr;
    MIDL_ES_ALLOC_ alloc_fn = nullptr;
    MIDL_ES_WRITE_ write_fn = nullptr;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
        style = h->style;
        header_done = h->header_done;
        fixed_buf = h->fixed_buf;
        dyn_buf = h->dyn_buf;
        buf_size = h->buf_size;
        encoded_size = h->encoded_size;
        user_state = h->user_state;
        alloc_fn = h->alloc_fn;
        write_fn = h->write_fn;
    }
    uint64_t payload64 = ((uint64_t)sm.BufferLength + 7ull) & ~7ull;
    uint64_t hdr64 = header_done ? 8ull : 16ull;
    uint64_t total64 = hdr64 + payload64;
    if (total64 > 0x7FFFFFFFull) return RPC_S_OUT_OF_MEMORY;
    ULONG payload_len = (ULONG)payload64;
    ULONG total = (ULONG)total64;
    char *out = nullptr;
    char *new_dyn = nullptr;
    if (style == MES_FIXED_BUFFER_HANDLE_) {
        uint32_t used32 = 0;
        if (encoded_size && !tt_peek_u32(encoded_size, &used32)) return RPC_S_INVALID_ARG;
        uint64_t used = used32;
        if (used + total64 > (uint64_t)buf_size) return RPC_S_OUT_OF_MEMORY;
        out = fixed_buf + (size_t)used;
        if (!out || !tt_mem_writable(out, total)) return RPC_S_OUT_OF_MEMORY;
    } else if (style == MES_DYNAMIC_BUFFER_HANDLE_) {
        uint32_t used32 = 0;
        if (encoded_size && !tt_peek_u32(encoded_size, &used32)) return RPC_S_INVALID_ARG;
        uint64_t used = used32;
        if (used + total64 > 0x7FFFFFFFull) return RPC_S_OUT_OF_MEMORY;
        void *old_dyn_p = nullptr;
        if (!dyn_buf || !tt_mem_writable(dyn_buf, sizeof *dyn_buf) || !tt_peek_ptr(dyn_buf, &old_dyn_p))
            return RPC_S_INVALID_ARG;
        char *old_dyn = (char *)old_dyn_p;
        if (used && old_dyn && !tt_mem_readable(old_dyn, (size_t)used)) return RPC_S_INVALID_ARG;
        if (sm.pfnAllocate) {
            if (!tt_code_callable((const void *)sm.pfnAllocate)) return RPC_S_INVALID_ARG;
            tt::AppCall app;
            new_dyn = (char *)sm.pfnAllocate((size_t)(used + total64));
        } else {
            new_dyn = (char *)tt_heap_alloc((size_t)(used + total64), true);
        }
        if (!new_dyn || !tt_mem_writable(new_dyn, (size_t)(used + total64))) {
            free_mes_dyn(new_dyn, sm.pfnFree);
            return RPC_S_OUT_OF_MEMORY;
        }
        if (h->closed.load(std::memory_order_acquire)) {
            free_mes_dyn(new_dyn, sm.pfnFree);
            return RPC_S_INVALID_ARG;
        }
        if (used && old_dyn && !tt_poke_copy(new_dyn, old_dyn, (size_t)used)) {
            free_mes_dyn(new_dyn, sm.pfnFree);
            return RPC_S_INVALID_ARG;
        }
        out = new_dyn + (size_t)used;
    } else {
        if (!alloc_fn || !tt_code_callable((const void *)alloc_fn) ||
            !write_fn || !tt_code_callable((const void *)write_fn))
            return RPC_S_INVALID_ARG;
        unsigned int req = total;
        { tt::AppCall app; alloc_fn(user_state, &out, &req); }
        if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
        if (!out || req < total || !tt_mem_writable(out, total)) return RPC_S_OUT_OF_MEMORY;
    }
    memset(out, 0, total);
    uint8_t *p = (uint8_t *)out;
    if (!header_done) {
        p[0] = 0x01; p[1] = 0x10; p[2] = 0x08; p[3] = 0x00;
        p[4] = 0xCC; p[5] = 0xCC; p[6] = 0xCC; p[7] = 0xCC;
        p += 8;
    }
    memcpy(p, &payload_len, 4);
    memset(p + 4, 0, 4);
    p += 8;
    sm.Buffer = sm.BufferStart = p;
    sm.BufferEnd = p + payload_len;
    MesDynUndo *dyn_ctx = nullptr;
    if (new_dyn) {
        dyn_ctx = new (std::nothrow) MesDynUndo{ new_dyn, sm.pfnFree };
        if (!dyn_ctx) { free_mes_dyn(new_dyn, sm.pfnFree); return RPC_S_OUT_OF_MEMORY; }
    }
    {
        tt::UnwindUndo dyn_undo(dyn_ctx, unwind_free_mes_dyn);
        err = eng_marshal_err(&sm, (unsigned char *)obj, fmt, false, false);
        dyn_undo.end();
    }
    delete dyn_ctx;
    if (err) {
        free_mes_dyn(new_dyn, sm.pfnFree);
        return err;
    }
    /* Commit state only after marshal succeeded; publish new_dyn before freeing old_dyn */
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if (h->closed.load(std::memory_order_acquire)) {
            l.unlock();
            free_mes_dyn(new_dyn, sm.pfnFree);
            return RPC_S_INVALID_ARG;
        }
        style = h->style;
        dyn_buf = h->dyn_buf;
        encoded_size = h->encoded_size;
        write_fn = h->write_fn;
        user_state = h->user_state;
    }
    if (new_dyn) {
        uint64_t used = 0;
        if (out >= new_dyn) used = (uint64_t)(out - new_dyn);
        void *old_dyn_p = nullptr;
        if (used && (!dyn_buf || !tt_peek_ptr(dyn_buf, &old_dyn_p))) {
            free_mes_dyn(new_dyn, sm.pfnFree);
            return RPC_S_INVALID_ARG;
        }
        uint32_t prev_sz = 0;
        if (encoded_size && !tt_peek_u32(encoded_size, &prev_sz)) {
            free_mes_dyn(new_dyn, sm.pfnFree);
            return RPC_S_INVALID_ARG;
        }
        if (encoded_size) {
            ULONG next_sz = (ULONG)(used + total);
            if (!tt_poke(encoded_size, next_sz)) {
                free_mes_dyn(new_dyn, sm.pfnFree);
                return RPC_S_INVALID_ARG;
            }
        }
        if (!dyn_buf || !tt_poke(dyn_buf, new_dyn)) {
            if (encoded_size) tt_poke(encoded_size, (ULONG)prev_sz);
            free_mes_dyn(new_dyn, sm.pfnFree);
            return RPC_S_INVALID_ARG;
        }
        {
            tt::SysvScopedLock l(g_ndr_handles_lock);
            if (!h->closed.load(std::memory_order_acquire)) h->header_done = true;
        }
        if (old_dyn_p && old_dyn_p != new_dyn) free_mes_dyn((char *)old_dyn_p, sm.pfnFree);
    } else if (style == MES_INCREMENTAL_HANDLE_) {
        if (!write_fn || !tt_code_callable((const void *)write_fn)) return RPC_S_INVALID_ARG;
        {
            tt::SysvScopedLock l(g_ndr_handles_lock);
            if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
            h->header_done = true;
        }
        tt::AppCall app;
        write_fn(user_state, out, total);
    } else {
        if (encoded_size) {
            uint32_t cur_used = 0;
            if (!tt_peek_u32(encoded_size, &cur_used)) return RPC_S_INVALID_ARG;
            ULONG next_sz = cur_used + total;
            if (!tt_poke(encoded_size, next_sz)) return RPC_S_INVALID_ARG;
        }
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if (!h->closed.load(std::memory_order_acquire)) h->header_done = true;
    }
    return 0;
}

static WINAPI DWORD mes_decode_one(MesHandle *h, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, void *obj)
{
    MIDL_STUB_MESSAGE_ sm;
    RPC_MESSAGE_ rm;
    init_mes_stub_msg(sm, rm, desc, false);
    DWORD style = 0;
    bool header_done = false;
    ULONG decode_pos = 0;
    void *user_state = nullptr;
    MIDL_ES_READ_ read_fn = nullptr;
    char *fixed_buf = nullptr;
    ULONG buf_size = 0;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
        style = h->style;
        header_done = h->header_done;
        decode_pos = h->decode_pos;
        user_state = h->user_state;
        read_fn = h->read_fn;
        fixed_buf = h->fixed_buf;
        buf_size = h->buf_size;
    }
    bool new_header_done = header_done;
    ULONG new_pos = decode_pos;
    uint8_t empty_dummy[8] = {};
    if (style == MES_INCREMENTAL_HANDLE_) {
        if (!read_fn || !tt_code_callable((const void *)read_fn)) return RPC_S_INVALID_ARG;
        unsigned int need_hdr = header_done ? 8u : 16u;
        unsigned int want = need_hdr;
        char *in_buf = nullptr;
        { tt::AppCall app; read_fn(user_state, &in_buf, &want); }
        if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
        if (!in_buf || want < need_hdr || (uintptr_t)in_buf > UINTPTR_MAX - need_hdr || !tt_mem_readable(in_buf, need_hdr))
            return RPC_X_BAD_STUB_DATA;
        uint8_t *hp = (uint8_t *)in_buf;
        if (!header_done) {
            if (hp[0] != 1) return RPC_X_BAD_STUB_DATA;
            hp += 8;
            new_header_done = true;
        }
        ULONG payload_len = rd_u32(hp);
        if (payload_len == 0) {
            sm.Buffer = sm.BufferStart = empty_dummy;
            sm.BufferEnd = empty_dummy;
        } else {
            unsigned int pw = payload_len;
            char *pbuf = nullptr;
            { tt::AppCall app; read_fn(user_state, &pbuf, &pw); }
            if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
            if (!pbuf || pw < payload_len || (uintptr_t)pbuf > UINTPTR_MAX - payload_len || !tt_mem_readable(pbuf, payload_len))
                return RPC_X_BAD_STUB_DATA;
            sm.Buffer = sm.BufferStart = (uint8_t *)pbuf;
            sm.BufferEnd = sm.Buffer + payload_len;
        }
    } else {
        if (!fixed_buf || decode_pos > buf_size) return RPC_X_BAD_STUB_DATA;
        ULONG avail = buf_size - decode_pos;
        ULONG need_hdr = header_done ? 8u : 16u;
        if (avail < need_hdr) return RPC_X_BAD_STUB_DATA;
        if ((uintptr_t)fixed_buf > UINTPTR_MAX - decode_pos - need_hdr ||
            !tt_mem_readable(fixed_buf + decode_pos, need_hdr))
            return RPC_X_BAD_STUB_DATA;
        uint8_t *hp = (uint8_t *)(fixed_buf + decode_pos);
        if (!header_done) {
            if (hp[0] != 1) return RPC_X_BAD_STUB_DATA;
            hp += 8;
            new_header_done = true;
        }
        ULONG payload_len = rd_u32(hp);
        if (payload_len > avail - need_hdr) return RPC_X_BAD_STUB_DATA;
        uint8_t *pb = (uint8_t *)(fixed_buf + decode_pos + need_hdr);
        if (payload_len && ((uintptr_t)pb > UINTPTR_MAX - payload_len || !tt_mem_readable(pb, payload_len)))
            return RPC_X_BAD_STUB_DATA;
        sm.Buffer = sm.BufferStart = pb;
        sm.BufferEnd = sm.Buffer + payload_len;
        new_pos = decode_pos + need_hdr + payload_len;
    }
    unsigned char *dst = (unsigned char *)obj;
    DWORD err = eng_unmarshal_err(&sm, &dst, fmt, 0, false, false);
    if (err) return err;
    /* Commit state only after unmarshal succeeded */
    tt::SysvScopedLock l(g_ndr_handles_lock);
    if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
    h->header_done = new_header_done;
    h->decode_pos = new_pos;
    return 0;
}

static WINAPI void tt_NdrMesTypeEncode2(void *handle, const void *pickling_info, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, const void *obj)
{
    (void)pickling_info;
    DWORD err = 0;
    {
        MesRef h(handle);
        if (!h || !desc || !fmt || !obj || h->opcode == MES_DECODE_) err = RPC_S_INVALID_ARG;
        else err = mes_encode_one(h.get(), desc, fmt, obj);
    }
    if (err) raise_rpc(err);
}

static WINAPI void tt_NdrMesTypeDecode2(void *handle, const void *pickling_info, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, void *obj)
{
    (void)pickling_info;
    DWORD err = 0;
    {
        MesRef h(handle);
        if (!h || !desc || !fmt || !obj || h->opcode != MES_DECODE_) err = RPC_S_INVALID_ARG;
        else err = mes_decode_one(h.get(), desc, fmt, obj);
    }
    if (err) raise_rpc(err);
}

static WINAPI void tt_NdrMesTypeFree2(void *handle, const void *pickling_info, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, void *obj)
{
    (void)handle; (void)pickling_info;
    if (!desc || !fmt || !obj) return;
    MIDL_STUB_MESSAGE_ sm;
    RPC_MESSAGE_ rm;
    init_mes_stub_msg(sm, rm, desc, false);
    eng_free(&sm, (unsigned char *)obj, fmt, false, false);
}

static uint8_t mes_simple_fc(short sz)
{
    if (sz == 1) return FC_BYTE;
    if (sz == 2) return FC_SHORT;
    if (sz == 4) return FC_LONG;
    if (sz == 8) return FC_HYPER;
    return 0;
}

static WINAPI SIZE_T tt_NdrMesSimpleTypeAlignSize(void *handle)
{
    bool hdr_done = false;
    bool ok = false;
    {
        MesRef h(handle);
        if (h) {
            tt::SysvScopedLock l(g_ndr_handles_lock);
            ok = !h->closed.load(std::memory_order_acquire);
            hdr_done = h->header_done;
        }
    }
    if (!ok) { raise_rpc(RPC_S_INVALID_ARG); return 0; }
    return hdr_done ? 16u : 24u;
}

static WINAPI void tt_NdrMesSimpleTypeEncode(void *handle, const MIDL_STUB_DESC_ *desc, const void *obj, short sz)
{
    uint8_t fc = mes_simple_fc(sz);
    DWORD err = 0;
    {
        MesRef h(handle);
        if (!h || !desc || !obj || !fc || h->opcode == MES_DECODE_ || !tt_mem_readable(obj, (size_t)sz)) {
            err = RPC_S_INVALID_ARG;
        } else {
            uint8_t fmt[2] = { fc, FC_END };
            err = mes_encode_one(h.get(), desc, fmt, obj);
        }
    }
    if (err) raise_rpc(err);
}

static WINAPI void tt_NdrMesSimpleTypeDecode(void *handle, void *obj, short sz)
{
    uint8_t fc = mes_simple_fc(sz);
    DWORD err = 0;
    {
        MesRef h(handle);
        if (!h || !obj || !fc || h->opcode != MES_DECODE_ || !tt_mem_writable(obj, (size_t)sz)) {
            err = RPC_S_INVALID_ARG;
        } else {
            MIDL_STUB_DESC_ dummy_desc{};
            uint8_t fmt[2] = { fc, FC_END };
            err = mes_decode_one(h.get(), &dummy_desc, fmt, obj);
        }
    }
    if (err) raise_rpc(err);
}

static WINAPI SIZE_T tt_NdrMesTypeAlignSize2(void *handle, const void *pickling_info, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, const void *obj)
{
    (void)pickling_info;
    DWORD err = 0;
    SIZE_T res = 0;
    {
        MesRef h(handle);
        if (!h || !desc || !fmt || !obj) {
            err = RPC_S_INVALID_ARG;
        } else {
            MIDL_STUB_MESSAGE_ sm;
            RPC_MESSAGE_ rm;
            init_mes_stub_msg(sm, rm, desc, true);
            err = eng_buffersize_err(&sm, (unsigned char *)obj, fmt, false, false);
            if (!err) {
                tt::SysvScopedLock l(g_ndr_handles_lock);
                if (h->closed.load(std::memory_order_acquire)) {
                    err = RPC_S_INVALID_ARG;
                } else {
                    uint64_t payload64 = ((uint64_t)sm.BufferLength + 7ull) & ~7ull;
                    uint64_t hdr64 = h->header_done ? 8ull : 16ull;
                    res = (SIZE_T)(hdr64 + payload64);
                }
            }
        }
    }
    if (err) { raise_rpc(err); return 0; }
    return res;
}

static WINAPI SIZE_T tt_NdrMesTypeAlignSize(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, const void *obj)
{
    return tt_NdrMesTypeAlignSize2(handle, nullptr, desc, fmt, obj);
}

static WINAPI void tt_NdrMesTypeEncode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, const void *obj)
{
    tt_NdrMesTypeEncode2(handle, nullptr, desc, fmt, obj);
}

static WINAPI void tt_NdrMesTypeDecode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, void *obj)
{
    tt_NdrMesTypeDecode2(handle, nullptr, desc, fmt, obj);
}

static WINAPI DWORD mes_proc_encode_decode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, uint8_t *frame);
#if TT_64
static WINAPI LONG_PTR tt_NdrMesProcEncodeDecode2(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, fmt);
    uint8_t *frame = (uint8_t *)ap;
    DWORD err = mes_proc_encode_decode(handle, desc, fmt, frame);
    __builtin_ms_va_end(ap);
    if (err) raise_rpc(err);
    return 0;
}
#else
static __attribute__((cdecl)) LONG_PTR tt_NdrMesProcEncodeDecode2(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    uint8_t *frame = (uint8_t *)ap;
    DWORD err = mes_proc_encode_decode(handle, desc, fmt, frame);
    __builtin_va_end(ap);
    if (err) raise_rpc(err);
    return 0;
}
#endif

/* Procedure-level pickling: parses MIDL /Oicf proc header + params when fmt starts with a proc handle byte,
 * or falls back to single type format string when raw type format byte is supplied. */
static WINAPI DWORD mes_proc_encode_decode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, uint8_t *frame)
{
    MesRef h(handle);
    if (!h || !desc || !fmt || !frame) return RPC_S_INVALID_ARG;
    DWORD opcode = 0;
    {
        tt::SysvScopedLock l(g_ndr_handles_lock);
        if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
        opcode = h->opcode;
    }
    uint8_t htype = fmt[0];
    bool is_proc = (htype == 0x00 || htype == FC_BIND_CONTEXT || htype == FC_BIND_GENERIC ||
                    htype == FC_BIND_PRIMITIVE || htype == FC_AUTO_HANDLE || htype == FC_CALLBACK_HANDLE);
    if (!is_proc) {
        void *obj = *(void **)frame;
        if (!obj) return 0;
        return opcode == MES_DECODE_ ? mes_decode_one(h.get(), desc, fmt, obj) : mes_encode_one(h.get(), desc, fmt, obj);
    }
    const uint8_t *p = fmt;
    uint8_t oi_flags = p[1];
    p += 2;
    if (oi_flags & 0x08 /* Oi_HAS_RPCFLAGS */) p += 4;
    p += 4; /* proc_num(2) + stack_size(2) */
    if (htype == 0x00) {
        /* explicit handle descriptor */
        uint8_t eh = *p;
        if (eh == FC_BIND_PRIMITIVE) p += 4;
        else if (eh == FC_BIND_GENERIC) p += 6;
        else if (eh == FC_BIND_CONTEXT) p += 6;
        else return RPC_S_INVALID_ARG;
    }
    /* Oif header: client_buf(2), server_buf(2), Oi2_flags(1), nparams(1) */
    uint8_t oi2_flags = p[4];
    uint8_t nparams = p[5];
    p += 6;
    if (oi2_flags & 0x40 /* HasExtensions */) {
        uint8_t ext_sz = *p;
        p += ext_sz;
    }
    const uint8_t *types = desc->pFormatTypes;
    for (uint8_t i = 0; i < nparams; i++) {
        if (h->closed.load(std::memory_order_acquire)) return RPC_S_INVALID_ARG;
        uint16_t attr = rd_u16(p);
        uint16_t stack_off = rd_u16(p + 2);
        uint16_t type_off = rd_u16(p + 4);
        p += 6;
        bool is_in = (attr & 0x0008u) != 0;
        bool is_out = (attr & 0x0010u) != 0;
        bool is_base = (attr & 0x0040u) != 0;
        bool is_sref = (attr & 0x0100u) != 0;
        if (opcode == MES_DECODE_ && !is_out && !is_in) continue;
        if (opcode != MES_DECODE_ && !is_in) continue;
        /* In MIDL proc pickling, handle is arg 0 (at offset 0), caller params start at stack_off - sizeof(void*) in frame */
        uint16_t rel_off = stack_off >= sizeof(void *) ? (uint16_t)(stack_off - sizeof(void *)) : stack_off;
        uint8_t *slot = frame + rel_off;
        void *target = (void *)slot;
        if (is_sref) {
            if (!tt_mem_readable(slot, sizeof(void *))) return RPC_S_INVALID_ARG;
            memcpy(&target, slot, sizeof(target));
        }
        if (!target) continue;
        uint8_t base_fmt[2] = { (uint8_t)(type_off & 0xFFu), FC_END };
        const uint8_t *tf = is_base ? base_fmt : (types ? types + type_off : nullptr);
        if (!tf) return RPC_S_INVALID_ARG;
        DWORD err = opcode == MES_DECODE_ ? mes_decode_one(h.get(), desc, tf, target) : mes_encode_one(h.get(), desc, tf, target);
        if (err) return err;
    }
    return 0;
}

#if TT_64
static WINAPI void tt_NdrMesProcEncodeDecode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, fmt);
    uint8_t *frame = (uint8_t *)ap;
    DWORD err = mes_proc_encode_decode(handle, desc, fmt, frame);
    __builtin_ms_va_end(ap);
    if (err) raise_rpc(err);
}
#else
static __attribute__((cdecl)) void tt_NdrMesProcEncodeDecode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    uint8_t *frame = (uint8_t *)ap;
    DWORD err = mes_proc_encode_decode(handle, desc, fmt, frame);
    __builtin_va_end(ap);
    if (err) raise_rpc(err);
}
#endif

/* ================================================================== NDR /Os Runtime Helpers */

struct NdrMemListNode_ {
    DWORD magic;
    DWORD size;
    DWORD unknown;
    NdrMemListNode_ *next;
};
static WINAPI void *tt_NdrAllocate(MIDL_STUB_MESSAGE_ *m, size_t len)
{
    if (m && !tt_mem_writable(m, sizeof(*m))) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    if (len > 0x7FFFFFF0u - sizeof(NdrMemListNode_) - 7u) { raise_rpc(RPC_S_OUT_OF_MEMORY); return nullptr; }
    size_t aligned = (len + 7u) & ~(size_t)7u;
    size_t total = aligned + sizeof(NdrMemListNode_);
    void *(WINAPI *pfn_alloc)(size_t) = nullptr;
    if (m && !tt_probe_peek_copy(&pfn_alloc, &m->pfnAllocate, sizeof(pfn_alloc))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    void *p = nullptr;
    if (pfn_alloc) {
        if (!tt_code_callable((const void *)pfn_alloc)) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
        tt::AppCall app;
        p = pfn_alloc(total);
    } else {
        p = tt_heap_alloc(total, false);
    }
    if (!p) { raise_rpc(RPC_S_OUT_OF_MEMORY); return nullptr; }
    if (m) {
        auto *node = (NdrMemListNode_ *)((char *)p + aligned);
        NdrMemListNode_ *prev = nullptr;
        if (!tt_mem_writable(m, sizeof(*m)) || !tt_mem_writable(node, sizeof(*node)) ||
            !tt_probe_peek_copy(&prev, &m->pMemoryList, sizeof(prev))) {
            raise_rpc(RPC_S_INVALID_ARG);
            return nullptr;
        }
        NdrMemListNode_ local_node{ 0x4D454D4Cu /* 'MEML' */, (DWORD)aligned, 0, prev };
        if (!tt_probe_poke_copy(node, &local_node, sizeof(local_node)) ||
            !tt_probe_poke_copy(&m->pMemoryList, &node, sizeof(node))) {
            raise_rpc(RPC_S_INVALID_ARG);
            return nullptr;
        }
    }
    return p;
}

static WINAPI void tt_NdrClearOutParameters(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt, void *arg)
{
    if (!m || !fmt || !arg || !tt_mem_writable(m, sizeof(*m)) || !tt_mem_readable(fmt, 1)) return;
    Eng e(m, M_FREE);
    if (*fmt >= FC_RP && *fmt <= FC_FP) {
        if (!tt_mem_readable(fmt, 4)) return;
        void *slot = arg;
        e.pointer((uint8_t *)&slot, fmt, true);
        uint32_t target_sz = 0;
        if (fmt[1] & FC_SIMPLE_POINTER) target_sz = base_mem_size(fmt[2]);
        else {
            const uint8_t *t = fmt + 2 + rd_s16(fmt + 2);
            target_sz = e.memsize(t);
        }
        if (target_sz && tt_mem_writable(arg, target_sz)) memset(arg, 0, target_sz);
    } else {
        uint32_t sz = e.memsize(fmt);
        if (sz && tt_mem_writable(arg, sz)) memset(arg, 0, sz);
    }
}

static WINAPI void tt_NdrConvert2(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt, LONG nparams)
{
    (void)fmt; (void)nparams;
    RPC_MESSAGE_ *rpc_msg = nullptr;
    ULONG rep = 0;
    if (!m || !tt_probe_peek_copy(&rpc_msg, &m->RpcMsg, sizeof(rpc_msg)) || !rpc_msg ||
        !tt_probe_peek_copy(&rep, &rpc_msg->DataRepresentation, sizeof(rep)))
        return;
    if ((rep & 0x0000FFFFu) == 0x00000010u) return;
    TT_TRACE("NdrConvert2: non-native data representation 0x%08lx\n", (unsigned long)rep);
}
static WINAPI void tt_NdrConvert(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt)
{
    tt_NdrConvert2(m, fmt, 0);
}

struct CorrInfo_ { uint8_t *mem; ULONG size; ULONG flags; };
static WINAPI TT_NOSP void tt_NdrCorrelationInitialize(MIDL_STUB_MESSAGE_ *m, void *mem, ULONG size, ULONG flags)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return;
    bool has_mem = mem && size >= sizeof(CorrInfo_);
    if (has_mem && !tt_mem_writable(mem, sizeof(CorrInfo_))) return;
    uint8_t inc = 0;
    if (!tt_probe_peek_copy(&inc, &m->CorrDespIncrement, sizeof(inc))) return;
    if (!inc) {
        uint8_t two = 2;
        if (!tt_probe_poke_copy(&m->CorrDespIncrement, &two, sizeof(two))) return;
    }
    void *pcorr = nullptr;
    if (has_mem) {
        CorrInfo_ ci{ (uint8_t *)mem, size, flags };
        if (!tt_probe_poke_copy(mem, &ci, sizeof(ci))) return;
        pcorr = mem;
    }
    (void)tt_probe_poke_copy(&m->pCorrInfo, &pcorr, sizeof(pcorr));
}
static WINAPI TT_NOSP void tt_NdrCorrelationPass(MIDL_STUB_MESSAGE_ *m)
{
    void *ci = nullptr;
    if (!m || !tt_probe_peek_copy(&ci, &m->pCorrInfo, sizeof(ci))) return;
    (void)ci;
}
static WINAPI TT_NOSP void tt_NdrCorrelationFree(MIDL_STUB_MESSAGE_ *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return;
    void *z = nullptr;
    (void)tt_probe_poke_copy(&m->pCorrInfo, &z, sizeof(z));
}

static WINAPI TT_NOSP LONG tt_NdrGetUserMarshalInfo(ULONG *pFlags, ULONG info_level, NDR_USER_MARSHAL_INFO_ *info)
{
    if (!pFlags || !info || !tt_mem_writable(info, sizeof(*info))) return RPC_S_INVALID_ARG;
    if (info_level != 1) return RPC_S_INVALID_ARG;
    USER_MARSHAL_CB_ cb;
    if (!tt_probe_peek_copy(&cb, pFlags, sizeof cb)) return RPC_S_INVALID_ARG;
    if (cb.Signature != 0x55535243u /* 'USRC' USER_MARSHAL_CB_SIGNATURE */ || !cb.pStubMsg)
        return RPC_S_INVALID_ARG;
    MIDL_STUB_MESSAGE_ sm;
    if (!tt_probe_peek_copy(&sm, cb.pStubMsg, sizeof sm)) return RPC_S_INVALID_ARG;
    static_assert(sizeof(NDR_USER_MARSHAL_INFO_) % sizeof(uint32_t) == 0);
    NDR_USER_MARSHAL_INFO_ out;
    for (size_t i = 0; i < sizeof(out) / sizeof(uint32_t); ++i)
        reinterpret_cast<volatile uint32_t *>(&out)[i] = 0;
    out.InformationLevel = 1;
    out.Level1.pfnAllocate = sm.pfnAllocate;
    out.Level1.pfnFree = sm.pfnFree;
    out.Level1.pRpcChannelBuffer = sm.pRpcChannelBuffer;
    if (cb.CBType == 1 /* USER_MARSHAL_CB_MARSHALL */ || cb.CBType == 2 /* USER_MARSHAL_CB_UNMARSHALL */) {
        uint8_t *base = nullptr, *end = nullptr;
        RPC_MESSAGE_ rm;
        if (sm.RpcMsg && tt_probe_peek_copy(&rm, sm.RpcMsg, sizeof rm) && rm.Buffer) {
            base = (uint8_t *)rm.Buffer;
            end = ((uintptr_t)base <= UINTPTR_MAX - rm.BufferLength) ? base + rm.BufferLength : (uint8_t *)UINTPTR_MAX;
        } else if (sm.BufferStart && sm.BufferEnd && sm.BufferEnd >= sm.BufferStart) {
            base = sm.BufferStart;
            end = sm.BufferEnd;
        }
        if (base) {
            if (!sm.Buffer || sm.Buffer < base || sm.Buffer > end) return 1784 /* ERROR_INVALID_USER_BUFFER */;
            out.Level1.Buffer = sm.Buffer;
            out.Level1.BufferSize = (ULONG)(end - sm.Buffer);
        } else {
            out.Level1.Buffer = sm.Buffer;
            out.Level1.BufferSize = (sm.BufferEnd && sm.Buffer && sm.BufferEnd >= sm.Buffer)
                ? (ULONG)(sm.BufferEnd - sm.Buffer) : sm.BufferLength;
        }
    }
    return tt_probe_poke_copy(info, &out, sizeof out) ? RPC_S_OK : RPC_S_INVALID_ARG;
}

static WINAPI TT_NOSP LONG tt_NdrMapCommAndFaultStatus(MIDL_STUB_MESSAGE_ *m, ULONG *comm, ULONG *fault, LONG status)
{
    (void)m;
    bool is_comm = false;
    switch ((ULONG)status) {
    case 6 /* ERROR_INVALID_HANDLE */:
    case 1702 /* RPC_S_INVALID_BINDING */:
    case 1717 /* RPC_S_UNKNOWN_IF */:
    case 1722 /* RPC_S_SERVER_UNAVAILABLE */:
    case 1723 /* RPC_S_SERVER_TOO_BUSY */:
    case 1727 /* RPC_S_CALL_FAILED_DNE */:
    case 1728 /* RPC_S_PROTOCOL_ERROR */:
    case 1730 /* RPC_S_UNSUPPORTED_TRANS_SYN */:
    case 1732 /* RPC_S_UNSUPPORTED_TYPE */:
    case 1745 /* RPC_S_PROCNUM_OUT_OF_RANGE */:
    case 1753 /* EPT_S_NOT_REGISTERED */:
    case 1820 /* RPC_S_COMM_FAILURE */:
        is_comm = true;
        break;
    default:
        break;
    }
    ULONG ustatus = (ULONG)status;
    if (is_comm) {
        if (comm) {
            if (!tt_mem_writable(comm, sizeof(*comm)) || !tt_probe_poke_copy(comm, &ustatus, sizeof(ustatus)))
                return RPC_S_INVALID_ARG;
            return RPC_S_OK;
        }
    } else {
        if (fault) {
            if (!tt_mem_writable(fault, sizeof(*fault)) || !tt_probe_poke_copy(fault, &ustatus, sizeof(ustatus)))
                return RPC_S_INVALID_ARG;
            return RPC_S_OK;
        }
    }
    return status;
}

static void stub_msg_init_common(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc,
                                 void *(WINAPI *pfn_alloc)(size_t), void (WINAPI *pfn_free)(void *))
{
    sm->RpcMsg = msg;
    sm->ReuseBuffer = 0;
    sm->pAllocAllNodesContext = nullptr;
    sm->pPointerQueueState = nullptr;
    sm->IgnoreEmbeddedPointers = 0;
    sm->PointerBufferMark = nullptr;
    sm->CorrDespIncrement = 0;
    sm->uFlags = 0;
    sm->UniquePtrCount = 0;
    sm->pfnAllocate = pfn_alloc;
    sm->pfnFree = pfn_free;
    sm->StackTop = nullptr;
    sm->StubDesc = desc;
    sm->FullPtrRefId = 0;
    sm->PointerLength = 0;
    sm->bits &= 0xFFFF0000u; /* zero lower 16 flag bits, keep fUnused3 unset */
    sm->dwDestContext = 2u;  /* MSHCTX_DIFFERENTMACHINE */
    sm->pvDestContext = nullptr;
    sm->pRpcChannelBuffer = nullptr;
    sm->pArrayInfo = nullptr;
    sm->dwStubPhase = 0;
    sm->pAsyncMsg = nullptr;
    sm->pCorrInfo = nullptr;
    sm->pCorrMemory = nullptr;
    sm->pMemoryList = nullptr;
}
static WINAPI void tt_NdrClientInitializeNew(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc, unsigned int proc_num)
{
    if (!msg || !sm || !desc || !tt_mem_writable(msg, sizeof(*msg)) || !tt_mem_writable(sm, sizeof(*sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    RPC_MESSAGE_ local_msg{};
    MIDL_STUB_MESSAGE_ local_sm{};
    const RPC_INTERFACE_ *if_info = nullptr;
    void *(WINAPI *pfn_alloc)(size_t) = nullptr;
    void (WINAPI *pfn_free)(void *) = nullptr;
    if (!tt_probe_peek_copy(&local_msg, msg, sizeof(local_msg)) ||
        !tt_probe_peek_copy(&local_sm, sm, sizeof(local_sm)) ||
        !tt_probe_peek_copy(&if_info, &desc->RpcInterfaceInformation, sizeof(if_info)) ||
        !tt_probe_peek_copy(&pfn_alloc, &desc->pfnAllocate, sizeof(pfn_alloc)) ||
        !tt_probe_peek_copy(&pfn_free, &desc->pfnFree, sizeof(pfn_free))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    local_msg.Handle = nullptr;
    local_msg.ProcNum = proc_num | 0x8000u; /* RPC_FLAGS_VALID_BIT */
    local_msg.RpcInterfaceInformation = (void *)if_info;
    local_msg.RpcFlags = 0;
    local_msg.DataRepresentation = 0x00000010u;
    stub_msg_init_common(msg, &local_sm, desc, pfn_alloc, pfn_free);
    local_sm.BufferStart = nullptr;
    local_sm.BufferEnd = nullptr;
    local_sm.BufferLength = 0;
    local_sm.IsClient = 1;
    if (!tt_mem_writable(msg, sizeof(local_msg)) || !tt_mem_writable(sm, sizeof(local_sm)) ||
        !tt_probe_poke_copy(msg, &local_msg, sizeof(local_msg)) ||
        !tt_probe_poke_copy(sm, &local_sm, sizeof(local_sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
}
static WINAPI unsigned char *tt_NdrServerInitializeNew(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc)
{
    if (!msg || !sm || !desc || !tt_mem_writable(sm, sizeof(*sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    RPC_MESSAGE_ local_msg{};
    MIDL_STUB_MESSAGE_ local_sm{};
    void *(WINAPI *pfn_alloc)(size_t) = nullptr;
    void (WINAPI *pfn_free)(void *) = nullptr;
    if (!tt_probe_peek_copy(&local_msg, msg, sizeof(local_msg)) ||
        !tt_probe_peek_copy(&local_sm, sm, sizeof(local_sm)) ||
        !tt_probe_peek_copy(&pfn_alloc, &desc->pfnAllocate, sizeof(pfn_alloc)) ||
        !tt_probe_peek_copy(&pfn_free, &desc->pfnFree, sizeof(pfn_free))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    stub_msg_init_common(msg, &local_sm, desc, pfn_alloc, pfn_free);
    local_sm.Buffer = local_sm.BufferStart = (uint8_t *)local_msg.Buffer;
    local_sm.BufferEnd = (local_sm.Buffer && (uintptr_t)local_sm.Buffer <= UINTPTR_MAX - local_msg.BufferLength)
        ? local_sm.Buffer + local_msg.BufferLength : nullptr;
    local_sm.BufferLength = 0;
    local_sm.IsClient = 0;
    local_sm.FullPtrXlatTables = nullptr;
    if (!tt_mem_writable(sm, sizeof(local_sm)) || !tt_probe_poke_copy(sm, &local_sm, sizeof(local_sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    return nullptr;
}
static constexpr unsigned STUB_FBUFFERVALID = 1u << 9;
static WINAPI unsigned char *tt_NdrGetBuffer(MIDL_STUB_MESSAGE_ *sm, ULONG len, void *handle)
{
    if (!sm || !tt_mem_writable(sm, sizeof(*sm))) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    RPC_MESSAGE_ *rpc_msg = nullptr;
    if (!tt_probe_peek_copy(&rpc_msg, &sm->RpcMsg, sizeof(rpc_msg)) || !rpc_msg ||
        !tt_mem_writable(rpc_msg, sizeof(*rpc_msg))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    unsigned ulen = (unsigned)len;
    if (!tt_probe_poke_copy(&rpc_msg->Handle, &handle, sizeof(handle)) ||
        !tt_probe_poke_copy(&rpc_msg->BufferLength, &ulen, sizeof(ulen))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    LONG st = api<LONG (WINAPI *)(RPC_MESSAGE_ *)>("rpcrt4", "I_RpcGetBuffer")(rpc_msg);
    if (st) { raise_rpc((DWORD)st); return nullptr; }
    void *buf_p = nullptr;
    ULONG bits = 0;
    if (!tt_probe_peek_copy(&buf_p, &rpc_msg->Buffer, sizeof(buf_p)) ||
        !tt_probe_peek_copy(&bits, &sm->bits, sizeof(bits)) ||
        !tt_mem_writable(sm, sizeof(*sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    uint8_t *buf = (uint8_t *)buf_p;
    bits |= STUB_FBUFFERVALID;
    if (!tt_probe_poke_copy(&sm->Buffer, &buf, sizeof(buf)) ||
        !tt_probe_poke_copy(&sm->bits, &bits, sizeof(bits))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    return buf;
}
static WINAPI void tt_NdrFreeBuffer(MIDL_STUB_MESSAGE_ *sm)
{
    if (!sm || !tt_mem_writable(sm, sizeof(*sm))) return;
    RPC_MESSAGE_ *rpc_msg = nullptr;
    ULONG bits = 0;
    if (!tt_probe_peek_copy(&rpc_msg, &sm->RpcMsg, sizeof(rpc_msg)) || !rpc_msg ||
        !tt_probe_peek_copy(&bits, &sm->bits, sizeof(bits)) || !(bits & STUB_FBUFFERVALID) ||
        !tt_mem_writable(rpc_msg, sizeof(*rpc_msg)))
        return;
    bits &= ~STUB_FBUFFERVALID;
    if (!tt_probe_poke_copy(&sm->bits, &bits, sizeof(bits))) return;
    api<LONG (WINAPI *)(RPC_MESSAGE_ *)>("rpcrt4", "I_RpcFreeBuffer")(rpc_msg);
}
static WINAPI unsigned char *tt_NdrSendReceive(MIDL_STUB_MESSAGE_ *sm, unsigned char *buf_end)
{
    if (!sm || !tt_mem_writable(sm, sizeof(*sm))) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    RPC_MESSAGE_ *rpc_msg = nullptr;
    uint8_t *buf_start = nullptr;
    if (!tt_probe_peek_copy(&rpc_msg, &sm->RpcMsg, sizeof(rpc_msg)) || !rpc_msg ||
        !tt_probe_peek_copy(&buf_start, &sm->BufferStart, sizeof(buf_start)) ||
        !tt_mem_writable(rpc_msg, sizeof(*rpc_msg))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    void *rpc_buf = nullptr;
    void *rpc_handle = nullptr;
    if (!tt_probe_peek_copy(&rpc_buf, &rpc_msg->Buffer, sizeof(rpc_buf)) ||
        !tt_probe_peek_copy(&rpc_handle, &rpc_msg->Handle, sizeof(rpc_handle))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    uint8_t *start = rpc_buf ? (uint8_t *)rpc_buf : buf_start;
    if (buf_end && start && buf_end >= start) {
        unsigned new_len = (unsigned)(buf_end - start);
        if (!tt_probe_poke_copy(&rpc_msg->BufferLength, &new_len, sizeof(new_len))) {
            raise_rpc(RPC_S_INVALID_ARG);
            return nullptr;
        }
    }
    DWORD fault = 0;
    DWORD st = tt_rpc_send_receive(rpc_handle, rpc_msg, &fault);
    if (st) { raise_rpc(st); return nullptr; }
    if (fault) { raise_rpc(fault); return nullptr; }
    void *out_buf = nullptr;
    unsigned out_len = 0;
    ULONG bits = 0;
    if (!tt_probe_peek_copy(&out_buf, &rpc_msg->Buffer, sizeof(out_buf)) ||
        !tt_probe_peek_copy(&out_len, &rpc_msg->BufferLength, sizeof(out_len)) ||
        !tt_probe_peek_copy(&bits, &sm->bits, sizeof(bits)) ||
        !tt_mem_writable(sm, sizeof(*sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    uint8_t *b = (uint8_t *)out_buf;
    uint8_t *bend = (b && (uintptr_t)b <= UINTPTR_MAX - out_len) ? b + out_len : nullptr;
    ULONG blen = out_len;
    if (b) bits |= STUB_FBUFFERVALID; else bits &= ~STUB_FBUFFERVALID;
    if (!tt_probe_poke_copy(&sm->Buffer, &b, sizeof(b)) ||
        !tt_probe_poke_copy(&sm->BufferStart, &b, sizeof(b)) ||
        !tt_probe_poke_copy(&sm->BufferEnd, &bend, sizeof(bend)) ||
        !tt_probe_poke_copy(&sm->BufferLength, &blen, sizeof(blen)) ||
        !tt_probe_poke_copy(&sm->bits, &bits, sizeof(bits))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return nullptr;
    }
    return b;
}

/* ================================================================== Proxy / Stub Buffer Helpers */

static WINAPI HRESULT tt_NdrProxyErrorHandler(DWORD code)
{
    if (!code) return S_OK;
    if ((LONG)code < 0) return (HRESULT)code;
    return (HRESULT)(0x80070000u | (code & 0xFFFFu));
}

static WINAPI void tt_NdrProxyInitialize(void *This, RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc, unsigned int proc_num)
{
    if (!msg || !sm || !desc) { raise_rpc(RPC_S_INVALID_ARG); return; }
    tt_NdrClientInitializeNew(msg, sm, desc, proc_num);
    if (This) {
        const GUID *piid = nullptr;
        IRpcChannelBuffer_ *chan = tt_ndr_proxy_channel(This, &piid);
        if (chan) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&sm->pRpcChannelBuffer), chan)) {
                tt_com_release_safe_ms(chan);
                raise_rpc(RPC_S_INVALID_ARG);
                return;
            }
            if (tt_probe_com_slots(chan, {6}, false)) {
                tt::AppCall app;
                chan->GetDestCtx(&sm->dwDestContext, &sm->pvDestContext);
            }
        }
    }
}
static WINAPI void tt_NdrProxyGetBuffer(void *This, MIDL_STUB_MESSAGE_ *sm)
{
    if (!This || !sm || !tt_mem_writable(sm, sizeof(*sm))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    RPC_MESSAGE_ *rpc_msg = sm->RpcMsg;
    IRpcChannelBuffer_ *chan = sm->pRpcChannelBuffer;
    ULONG buf_len = sm->BufferLength;
    if (!rpc_msg || !chan || !tt_mem_writable(rpc_msg, sizeof(*rpc_msg))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    const GUID *piid = nullptr;
    if (IRpcChannelBuffer_ *ch = tt_ndr_proxy_channel(This, &piid)) {
        if (tt::com_outer_slot_ok(ch, 2)) { tt::AppCall app; ch->Release(); }
    }
    if (!piid) {
        void *vtbl = nullptr;
        if (tt_peek_ptr(This, &vtbl) && vtbl && (uintptr_t)vtbl >= sizeof(void *)) {
            void *p = nullptr;
            if (tt_peek_ptr((const char *)vtbl - sizeof(void *), &p)) piid = (const GUID *)p;
        }
    }
    GUID iid{};
    if (!piid || !tt_peek_copy(&iid, piid, sizeof(iid)) ||
        !tt_probe_com_slots(chan, {3}, false)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (!tt_poke(&rpc_msg->BufferLength, (unsigned)buf_len)) { raise_rpc(RPC_S_INVALID_ARG); return; }
    HRESULT hr;
    { tt::AppCall app; hr = chan->GetBuffer(rpc_msg, iid); }
    if (hr < 0) { raise_rpc((DWORD)hr); return; }
    void *buf_p = nullptr;
    uint32_t out_len = 0;
    if (!tt_peek_ptr(&rpc_msg->Buffer, &buf_p) || !tt_peek_u32(&rpc_msg->BufferLength, &out_len)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    uint8_t *b = (uint8_t *)buf_p;
    uint8_t *bend = (b && (uintptr_t)b <= UINTPTR_MAX - out_len) ? b + out_len : nullptr;
    if (!tt_poke(&sm->Buffer, b) || !tt_poke(&sm->BufferStart, b) || !tt_poke(&sm->BufferEnd, bend)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
}
static WINAPI void tt_NdrProxySendReceive(void *This, MIDL_STUB_MESSAGE_ *sm)
{
    (void)This;
    if (!sm || !tt_mem_writable(sm, sizeof(*sm))) { raise_rpc(RPC_S_INVALID_ARG); return; }
    RPC_MESSAGE_ *rpc_msg = sm->RpcMsg;
    IRpcChannelBuffer_ *chan = sm->pRpcChannelBuffer;
    if (!rpc_msg || !chan || !tt_mem_writable(rpc_msg, sizeof(*rpc_msg)) ||
        !tt_probe_com_slots(chan, {4}, false)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (sm->Buffer && sm->BufferStart && sm->Buffer >= sm->BufferStart)
        rpc_msg->BufferLength = (unsigned)(sm->Buffer - sm->BufferStart);
    ULONG status = 0;
    HRESULT hr;
    { tt::AppCall app; hr = chan->SendReceive(rpc_msg, &status); }
    if (hr < 0) { raise_rpc(status ? status : (DWORD)hr); return; }
    void *buf_p = nullptr;
    uint32_t out_len = 0;
    if (!tt_peek_ptr(&rpc_msg->Buffer, &buf_p) || !tt_peek_u32(&rpc_msg->BufferLength, &out_len)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    uint8_t *b = (uint8_t *)buf_p;
    uint8_t *bend = (b && (uintptr_t)b <= UINTPTR_MAX - out_len) ? b + out_len : nullptr;
    ULONG blen = out_len;
    if (!tt_poke(&sm->Buffer, b) || !tt_poke(&sm->BufferStart, b) ||
        !tt_poke(&sm->BufferEnd, bend) || !tt_poke(&sm->BufferLength, blen)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
}
static WINAPI void tt_NdrProxyFreeBuffer(void *This, MIDL_STUB_MESSAGE_ *sm)
{
    (void)This;
    if (!sm || !tt_mem_writable(sm, sizeof(*sm))) return;
    IRpcChannelBuffer_ *ch = nullptr;
    RPC_MESSAGE_ *rpc_msg = nullptr;
    if (!tt_probe_peek_copy(&ch, &sm->pRpcChannelBuffer, sizeof(ch)) || !ch) return;
    (void)tt_probe_peek_copy(&rpc_msg, &sm->RpcMsg, sizeof(rpc_msg));
    (void)tt::com_clear(&sm->pRpcChannelBuffer);
    (void)tt::com_clear(&sm->Buffer);
    (void)tt::com_clear(&sm->BufferStart);
    (void)tt::com_clear(&sm->BufferEnd);
    tt::UnwindUndo rel_undo(ch, [](void *p) {
        if (tt_unwind_ending || !p) return;
        auto *c = (IRpcChannelBuffer_ *)p;
        if (tt_probe_com_slots(c, {2}, false)) { tt::AppCall app; c->Release(); }
    });
    void *buf_p = nullptr;
    if (rpc_msg && tt_mem_readable(rpc_msg, sizeof(*rpc_msg)) &&
        tt_peek_ptr(&rpc_msg->Buffer, &buf_p) && buf_p && tt_probe_com_slots(ch, {5}, false)) {
        tt::AppCall app;
        ch->FreeBuffer(rpc_msg);
    }
    rel_undo.end();
    if (tt_probe_com_slots(ch, {2}, false)) {
        tt::AppCall app;
        ch->Release();
    }
}

static WINAPI void tt_rpc_ndr_sbuf_Initialize(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc, IRpcChannelBuffer_ *chan)
{
    if (!msg || !sm || !desc) { raise_rpc(RPC_S_INVALID_ARG); return; }
    tt_NdrServerInitializeNew(msg, sm, desc);
    sm->pRpcChannelBuffer = chan;
    if (chan && tt_probe_com_slots(chan, {6}, false)) {
        tt::AppCall app;
        chan->GetDestCtx(&sm->dwDestContext, &sm->pvDestContext);
    }
}
static WINAPI void tt_NdrServerInitializeMarshall(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm)
{
    if (!msg || !sm || !tt_mem_readable(msg, sizeof(*msg)) || !tt_mem_writable(sm, sizeof(*sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    sm->RpcMsg = msg;
    sm->Buffer = sm->BufferStart = (uint8_t *)msg->Buffer;
    sm->BufferEnd = sm->Buffer ? sm->Buffer + msg->BufferLength : nullptr;
    sm->BufferLength = 0;
    sm->IsClient = 0;
    sm->IgnoreEmbeddedPointers = 0;
}
static WINAPI void tt_rpc_ndr_sbuf_InitializeMarshall(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, IRpcChannelBuffer_ *chan)
{
    if (!msg || !sm || !tt_mem_readable(msg, sizeof(*msg)) || !tt_mem_writable(sm, sizeof(*sm))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    sm->RpcMsg = msg;
    sm->BufferLength = 0;
    sm->IgnoreEmbeddedPointers = 0;
    sm->pRpcChannelBuffer = chan;
    if (chan && tt_probe_com_slots(chan, {6}, false)) {
        tt::AppCall app;
        chan->GetDestCtx(&sm->dwDestContext, &sm->pvDestContext);
    }
}
static WINAPI void tt_rpc_ndr_sbuf_GetBuffer(void *sbuf, IRpcChannelBuffer_ *chan, MIDL_STUB_MESSAGE_ *sm);
static WINAPI void tt_NdrServerMarshall(void *pThis, IRpcChannelBuffer_ *chan, MIDL_STUB_MESSAGE_ *sm, const uint8_t *fmt)
{
    if (!sm || !fmt || !tt_mem_writable(sm, sizeof(*sm)) || !tt_mem_readable(fmt, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (sm->StackTop && base_wire_size(*fmt)) {
        sm->BufferLength = 0;
        eng_buffersize(sm, sm->StackTop, fmt, false, false);
        if (pThis && chan) tt_rpc_ndr_sbuf_GetBuffer(pThis, chan, sm);
        else if (sm->RpcMsg && !sm->Buffer) tt_NdrGetBuffer(sm, sm->BufferLength, sm->RpcMsg->Handle);
        if (sm->Buffer) eng_marshal(sm, sm->StackTop, fmt, false, false);
    } else if (pThis && chan && sm->RpcMsg) {
        tt_rpc_ndr_sbuf_GetBuffer(pThis, chan, sm);
    }
}
static WINAPI void tt_NdrServerUnmarshall(IRpcChannelBuffer_ *chan, RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm,
                                          const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, void *param_list)
{
    if (!msg || !sm || !desc || !fmt || !tt_mem_readable(msg, sizeof(*msg)) ||
        !tt_mem_writable(sm, sizeof(*sm)) || !tt_mem_readable(fmt, 1)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (chan) tt_rpc_ndr_sbuf_Initialize(msg, sm, desc, chan);
    else tt_NdrServerInitializeNew(msg, sm, desc);
    sm->StackTop = (uint8_t *)param_list;
    if (param_list && sm->Buffer && base_wire_size(*fmt)) {
        unsigned char *dst = (unsigned char *)param_list;
        eng_unmarshal(sm, &dst, fmt, 0, false, false);
    }
}
static WINAPI void tt_rpc_ndr_sbuf_GetBuffer(void *sbuf, IRpcChannelBuffer_ *chan, MIDL_STUB_MESSAGE_ *sm)
{
    if (!sbuf || !chan || !sm || !tt_mem_writable(sm, sizeof(*sm)) || !tt_mem_readable(sbuf, sizeof(CStdStubBuffer_))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    RPC_MESSAGE_ *rpc_msg = sm->RpcMsg;
    if (!rpc_msg || !tt_mem_writable(rpc_msg, sizeof(*rpc_msg))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    CStdStubBuffer_ *sb = (CStdStubBuffer_ *)sbuf;
    if (!sb->lpVtbl || (uintptr_t)sb->lpVtbl < offsetof(CInterfaceStubVtbl_, vtbl)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    const CInterfaceStubVtbl_ *sv = (const CInterfaceStubVtbl_ *)((const char *)sb->lpVtbl - offsetof(CInterfaceStubVtbl_, vtbl));
    GUID iid{};
    if (!tt_mem_readable(&sv->header, sizeof(CInterfaceStubHeader_)) || !sv->header.piid ||
        !tt_peek_copy(&iid, sv->header.piid, sizeof(iid))) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    if (!tt_probe_com_slots(chan, {3}, false)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    rpc_msg->BufferLength = sm->BufferLength;
    HRESULT hr;
    { tt::AppCall app; hr = chan->GetBuffer(rpc_msg, iid); }
    if (hr < 0) { raise_rpc((DWORD)hr); return; }
    void *buf_p = nullptr;
    uint32_t out_len = 0;
    if (!tt_peek_ptr(&rpc_msg->Buffer, &buf_p) || !tt_peek_u32(&rpc_msg->BufferLength, &out_len)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
    uint8_t *b = (uint8_t *)buf_p;
    uint8_t *bend = (b && (uintptr_t)b <= UINTPTR_MAX - out_len) ? b + out_len : nullptr;
    if (!tt_poke(&sm->Buffer, b) || !tt_poke(&sm->BufferStart, b) || !tt_poke(&sm->BufferEnd, bend)) {
        raise_rpc(RPC_S_INVALID_ARG);
        return;
    }
}

/* ================================================================== Server / Async NDR Calls */

static WINAPI LONG tt_rpc_ndr_sbuf_Call(void *sbuf, IRpcChannelBuffer_ *chan, RPC_MESSAGE_ *msg, DWORD *phase)
{
    if (phase && !tt::com_poke_u32_ms(phase, 0)) { raise_rpc(RPC_S_INVALID_ARG); return 0; }
    DWORD st = stub_call(sbuf, chan, msg);
    if (st) raise_rpc(st);
    if (phase) (void)tt::com_poke_u32_ms(phase, 2);
    return 0;
}
static WINAPI void tt_NdrServerCall(RPC_MESSAGE_ *msg)
{
    DWORD st = stub_call(nullptr, nullptr, msg);
    if (st) raise_rpc(st);
}
static WINAPI LONG tt_rpc_ndr_sbuf_AsyncCall(void *sbuf, IRpcChannelBuffer_ *chan, RPC_MESSAGE_ *msg, DWORD *phase)
{
    return tt_rpc_ndr_sbuf_Call(sbuf, chan, msg, phase);
}
static WINAPI LONG tt_rpc_ndr_dcom_async_sbuf_Call(void *pThis, IRpcChannelBuffer_ *chan, RPC_MESSAGE_ *msg, DWORD *phase)
{
    if (!pThis || !chan || !msg || !tt_mem_readable(msg, sizeof(*msg))) return (LONG)E_INVALIDARG;
    if (phase && !tt_mem_writable(phase, sizeof(DWORD))) return (LONG)E_INVALIDARG;
    return tt_rpc_ndr_sbuf_AsyncCall(pThis, chan, msg, phase);
}
#if TT_64
static WINAPI LONG_PTR tt_NdrDcomAsyncClientCall(const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    if (!desc || !fmt || !tt_mem_readable(desc, sizeof(*desc)) || !tt_mem_readable(fmt, 2))
        return (LONG_PTR)(HRESULT)E_INVALIDARG;
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, fmt);
    uint8_t *frame = (uint8_t *)ap;
    void *this_ptr = (frame && tt_mem_readable(frame, sizeof(void *))) ? *(void **)frame : nullptr;
    if (!this_ptr) {
        __builtin_ms_va_end(ap);
        return (LONG_PTR)(HRESULT)E_INVALIDARG;
    }
    uint64_t r = tt_ndr_client_entry(desc, desc->pFormatTypes, fmt, frame, true);
    __builtin_ms_va_end(ap);
    return (LONG_PTR)r;
}
#else
static __attribute__((cdecl)) LONG_PTR tt_NdrDcomAsyncClientCall(const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    if (!desc || !fmt || !tt_mem_readable(desc, sizeof(*desc)) || !tt_mem_readable(fmt, 2))
        return (LONG_PTR)(HRESULT)E_INVALIDARG;
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    uint8_t *frame = __builtin_va_arg(ap, uint8_t *);
    __builtin_va_end(ap);
    void *this_ptr = (frame && tt_mem_readable(frame, sizeof(void *))) ? *(void **)frame : nullptr;
    if (!this_ptr)
        return (LONG_PTR)(HRESULT)E_INVALIDARG;
    uint64_t r = tt_ndr_client_entry(desc, desc->pFormatTypes, fmt, frame, false);
    return (LONG_PTR)r;
}
#endif
static WINAPI void tt_NdrAsyncServerCall(RPC_MESSAGE_ *msg)
{
    tt_NdrServerCall(msg);
}

static WINAPI LONG_PTR tt_NdrpClientCall2(const MIDL_STUB_DESC_ *desc, const uint8_t *f, void **stack_top, unsigned char fpu_args)
{
    (void)fpu_args;
    return (LONG_PTR)tt_ndr_client_entry(desc, desc ? desc->pFormatTypes : nullptr, f, (uint8_t *)stack_top, false);
}

#if TT_64
static WINAPI uint64_t tt_NdrAsyncClientCall(const MIDL_STUB_DESC_ *desc, const uint8_t *f, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, f);
    uint8_t *frame = (uint8_t *)ap;
    RPC_ASYNC_STATE_ *as = frame ? *(RPC_ASYNC_STATE_ **)frame : nullptr;
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG) {
        __builtin_ms_va_end(ap);
        raise_rpc(RPC_S_INVALID_ASYNC_HANDLE);
        return 0;
    }
    /* MIDL /Oicf async proc format strings index pAsync at offset 0 of the call frame */
    DWORD st = tt_rpc_async_dispatch(as, desc, desc ? desc->pFormatTypes : nullptr, f, frame, true);
    __builtin_ms_va_end(ap);
    if (st) raise_rpc(st);
    return 0;
}
static WINAPI uint64_t tt_Ndr64AsyncClientCall(const MIDL_STUBLESS_PROXY_INFO_ *info, ULONG n, void *ret, ...)
{
    (void)ret;
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, ret);
    uint8_t *frame = (uint8_t *)ap;
    const uint8_t *f = nullptr, *types = nullptr;
    if (!tt_ndr_proxy_format(info, n, &f, &types)) {
        __builtin_ms_va_end(ap);
        raise_rpc(RPC_S_CANNOT_SUPPORT);
        return 0;
    }
    RPC_ASYNC_STATE_ *as = frame ? *(RPC_ASYNC_STATE_ **)frame : nullptr;
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG) {
        __builtin_ms_va_end(ap);
        raise_rpc(RPC_S_INVALID_ASYNC_HANDLE);
        return 0;
    }
    DWORD st = tt_rpc_async_dispatch(as, info->pStubDesc, types, f, frame, true);
    __builtin_ms_va_end(ap);
    if (st) raise_rpc(st);
    return 0;
}
#else
static __attribute__((cdecl)) uint32_t tt_NdrAsyncClientCall(const MIDL_STUB_DESC_ *desc, const uint8_t *f, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, f);
    uint8_t *frame = __builtin_va_arg(ap, uint8_t *);
    __builtin_va_end(ap);
    RPC_ASYNC_STATE_ *as = (frame && tt_mem_readable(frame, sizeof(void *))) ? *(RPC_ASYNC_STATE_ **)frame : nullptr;
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG) {
        raise_rpc(RPC_S_INVALID_ASYNC_HANDLE);
        return 0;
    }
    DWORD st = tt_rpc_async_dispatch(as, desc, desc ? desc->pFormatTypes : nullptr, f, frame, false);
    if (st) raise_rpc(st);
    return 0;
}
#endif

/* ================================================================== TypeInfo Proxy/Stub */

static WINAPI HRESULT tt_CreateProxyFromTypeInfo(ITypeInfo_ *ti, tt::IUnknown *outer, const GUID *riid, void **ppProxy, void **ppv)
{
    if (!ppProxy || !ppv || !tt_mem_writable(ppProxy, sizeof(*ppProxy)) || !tt_mem_writable(ppv, sizeof(*ppv)))
        return E_INVALIDARG;
    if (!tt_poke_zero(ppProxy, sizeof(*ppProxy)) || !tt_poke_zero(ppv, sizeof(*ppv))) return E_POINTER;
    GUID req_iid{};
    if (!ti || !riid || !tt_probe_read_guid(riid, &req_iid) || !tt_probe_com_slots(ti, {3, 19}, false))
        return E_INVALIDARG;
    TYPEATTR_ *attr = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = ti->GetTypeAttr(&attr); }
    if (hr < 0 || !attr) return hr < 0 ? hr : E_FAIL;
    GUID iid{};
    int64_t g0 = 0, g1 = 0;
    bool ok_attr = tt_peek_i64((const char *)&attr->guid, &g0) &&
                   tt_peek_i64((const char *)&attr->guid + 8, &g1);
    if (ok_attr) {
        memcpy((char *)&iid, &g0, 8);
        memcpy((char *)&iid + 8, &g1, 8);
    }
    { tt::AppCall app; ti->ReleaseTypeAttr(attr); }
    if (!ok_attr) return E_FAIL;
    if (!(iid == req_iid)) return E_NOINTERFACE;
    GUID clsid{};
    hr = api<HRESULT (WINAPI *)(const GUID &, GUID *)>("ole32", "CoGetPSClsid")(req_iid, &clsid);
    if (hr < 0) return hr;
    IPSFactoryBuf_ *psf = nullptr;
    hr = api<HRESULT (WINAPI *)(const GUID &, DWORD, void *, const GUID &, void **)>("ole32", "CoGetClassObject")(clsid, 1, nullptr, IID_IPSF_, (void **)&psf);
    if (hr < 0 || !psf) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo psf_undo(psf, [](void *p) {
        if (tt_unwind_ending || !p) return;
        auto *f = (IPSFactoryBuf_ *)p;
        if (tt_probe_com_slots(f, {2}, false)) { tt::AppCall app; f->Release(); }
    });
    struct ProxyStage { GUID iid; void *proxy; void *pv; };
    tt::GuestScratch<ProxyStage> st;
    if (!st) {
        psf_undo.end();
        if (tt_probe_com_slots(psf, {2}, false)) { tt::AppCall app; psf->Release(); }
        return E_OUTOFMEMORY;
    }
    st->iid = req_iid;
    st->proxy = nullptr;
    st->pv = nullptr;
    if (!tt_probe_com_slots(psf, {3}, false)) {
        hr = E_FAIL;
    } else {
        tt::AppCall app;
        hr = psf->CreateProxy(outer, st->iid, &st->proxy, &st->pv);
    }
    void *res_proxy = st->proxy;
    void *res_pv = st->pv;
    psf_undo.end();
    if (tt_probe_com_slots(psf, {2}, false)) { tt::AppCall app; psf->Release(); }
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(ppProxy, res_proxy)) {
        if (res_proxy) tt_com_release_safe_ms(res_proxy);
        if (res_pv) tt_com_release_safe_ms(res_pv);
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(ppv, res_pv)) {
        (void)tt::com_clear(ppProxy);
        if (res_proxy) tt_com_release_safe_ms(res_proxy);
        if (res_pv) tt_com_release_safe_ms(res_pv);
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_rpc_CreateServerFromTypeInfo(ITypeInfo_ *ti, const GUID *riid, tt::IUnknown *server, void **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut))) return E_INVALIDARG;
    if (!tt::com_clear(ppOut)) return E_POINTER;
    GUID req_iid{};
    if (!ti || !riid || !tt_probe_read_guid(riid, &req_iid) || !tt_probe_com_slots(ti, {3, 19}, false))
        return E_INVALIDARG;
    TYPEATTR_ *attr = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = ti->GetTypeAttr(&attr); }
    if (hr < 0 || !attr) return hr < 0 ? hr : E_FAIL;
    GUID iid{};
    int64_t g0 = 0, g1 = 0;
    bool ok_attr = tt_peek_i64((const char *)&attr->guid, &g0) &&
                   tt_peek_i64((const char *)&attr->guid + 8, &g1);
    if (ok_attr) {
        memcpy((char *)&iid, &g0, 8);
        memcpy((char *)&iid + 8, &g1, 8);
    }
    { tt::AppCall app; ti->ReleaseTypeAttr(attr); }
    if (!ok_attr) return E_FAIL;
    if (!(iid == req_iid)) return E_NOINTERFACE;
    GUID clsid{};
    hr = api<HRESULT (WINAPI *)(const GUID &, GUID *)>("ole32", "CoGetPSClsid")(req_iid, &clsid);
    if (hr < 0) return hr;
    IPSFactoryBuf_ *psf = nullptr;
    hr = api<HRESULT (WINAPI *)(const GUID &, DWORD, void *, const GUID &, void **)>("ole32", "CoGetClassObject")(clsid, 1, nullptr, IID_IPSF_, (void **)&psf);
    if (hr < 0 || !psf) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo psf_undo(psf, [](void *p) {
        if (tt_unwind_ending || !p) return;
        auto *f = (IPSFactoryBuf_ *)p;
        if (tt_probe_com_slots(f, {2}, false)) { tt::AppCall app; f->Release(); }
    });
    struct StubStage { GUID iid; void *stub; };
    tt::GuestScratch<StubStage> st;
    if (!st) {
        psf_undo.end();
        if (tt_probe_com_slots(psf, {2}, false)) { tt::AppCall app; psf->Release(); }
        return E_OUTOFMEMORY;
    }
    st->iid = req_iid;
    st->stub = nullptr;
    if (!tt_probe_com_slots(psf, {4}, false)) {
        hr = E_FAIL;
    } else {
        tt::AppCall app;
        hr = psf->CreateStub(st->iid, server, &st->stub);
    }
    void *res_stub = st->stub;
    psf_undo.end();
    if (tt_probe_com_slots(psf, {2}, false)) { tt::AppCall app; psf->Release(); }
    if (hr < 0) return hr;
    HRESULT pub = tt::com_publish_guest_owned(ppOut, res_stub);
    return pub < 0 ? pub : hr;
}

TT_EXPORTS("rpcrt4", rpcrt4_ndr_ext,
    TT_X(NdrSimpleTypeMarshall), TT_X(NdrSimpleTypeUnmarshall),
    TT_X(NdrPointerMarshall), TT_X(NdrPointerUnmarshall), TT_X(NdrPointerBufferSize), TT_X(NdrPointerMemorySize), TT_X(NdrPointerFree),
    TT_X(NdrSimpleStructMarshall), TT_X(NdrSimpleStructUnmarshall), TT_X(NdrSimpleStructBufferSize), TT_X(NdrSimpleStructMemorySize), TT_X(NdrSimpleStructFree),
    TT_X(NdrConformantStructMarshall), TT_X(NdrConformantStructUnmarshall), TT_X(NdrConformantStructBufferSize), TT_X(NdrConformantStructMemorySize), TT_X(NdrConformantStructFree),
    TT_X(NdrConformantVaryingStructMarshall), TT_X(NdrConformantVaryingStructUnmarshall), TT_X(NdrConformantVaryingStructBufferSize), TT_X(NdrConformantVaryingStructMemorySize), TT_X(NdrConformantVaryingStructFree),
    TT_X(NdrComplexStructMarshall), TT_X(NdrComplexStructUnmarshall), TT_X(NdrComplexStructBufferSize), TT_X(NdrComplexStructMemorySize), TT_X(NdrComplexStructFree),
    TT_X(NdrHardStructMarshall), TT_X(NdrHardStructUnmarshall), TT_X(NdrHardStructBufferSize), TT_X(NdrHardStructMemorySize), TT_X(NdrHardStructFree),
    TT_X(NdrTypeMarshall), TT_X(NdrTypeUnmarshall), TT_X(NdrTypeSize), TT_X(NdrTypeFree),
    TT_X(NdrUnmarshallBasetypeInline), TT_X(NdrUserMarshalSimpleTypeConvert), TT_X(NdrpMemoryIncrement),
    TT_X(NdrPartialIgnoreClientBufferSize), TT_X(NdrPartialIgnoreClientMarshall), TT_X(NdrPartialIgnoreServerUnmarshall),
    TT_X(NdrFixedArrayMarshall), TT_X(NdrFixedArrayUnmarshall), TT_X(NdrFixedArrayBufferSize), TT_X(NdrFixedArrayMemorySize), TT_X(NdrFixedArrayFree),
    TT_X(NdrConformantArrayMarshall), TT_X(NdrConformantArrayUnmarshall), TT_X(NdrConformantArrayBufferSize), TT_X(NdrConformantArrayMemorySize), TT_X(NdrConformantArrayFree),
    TT_X(NdrConformantVaryingArrayMarshall), TT_X(NdrConformantVaryingArrayUnmarshall), TT_X(NdrConformantVaryingArrayBufferSize), TT_X(NdrConformantVaryingArrayMemorySize), TT_X(NdrConformantVaryingArrayFree),
    TT_X(NdrVaryingArrayMarshall), TT_X(NdrVaryingArrayUnmarshall), TT_X(NdrVaryingArrayBufferSize), TT_X(NdrVaryingArrayMemorySize), TT_X(NdrVaryingArrayFree),
    TT_X(NdrComplexArrayMarshall), TT_X(NdrComplexArrayUnmarshall), TT_X(NdrComplexArrayBufferSize), TT_X(NdrComplexArrayMemorySize), TT_X(NdrComplexArrayFree),
    TT_X(NdrConformantStringMarshall), TT_X(NdrConformantStringUnmarshall), TT_X(NdrConformantStringBufferSize), TT_X(NdrConformantStringMemorySize),
    TT_X(NdrNonConformantStringMarshall), TT_X(NdrNonConformantStringUnmarshall), TT_X(NdrNonConformantStringBufferSize), TT_X(NdrNonConformantStringMemorySize),
    TT_X(NdrEncapsulatedUnionMarshall), TT_X(NdrEncapsulatedUnionUnmarshall), TT_X(NdrEncapsulatedUnionBufferSize), TT_X(NdrEncapsulatedUnionMemorySize), TT_X(NdrEncapsulatedUnionFree),
    TT_X(NdrNonEncapsulatedUnionMarshall), TT_X(NdrNonEncapsulatedUnionUnmarshall), TT_X(NdrNonEncapsulatedUnionBufferSize), TT_X(NdrNonEncapsulatedUnionMemorySize), TT_X(NdrNonEncapsulatedUnionFree),
    TT_X(NdrByteCountPointerMarshall), TT_X(NdrByteCountPointerUnmarshall), TT_X(NdrByteCountPointerBufferSize), TT_X(NdrByteCountPointerFree),
    TT_X(NdrUserMarshalMarshall), TT_X(NdrUserMarshalUnmarshall), TT_X(NdrUserMarshalBufferSize), TT_X(NdrUserMarshalMemorySize), TT_X(NdrUserMarshalFree),
    TT_X(NdrInterfacePointerMarshall), TT_X(NdrInterfacePointerUnmarshall), TT_X(NdrInterfacePointerBufferSize), TT_X(NdrInterfacePointerMemorySize), TT_X(NdrInterfacePointerFree),
    TT_X(NdrRangeUnmarshall),
    TT_X(NdrXmitOrRepAsMarshall), TT_X(NdrXmitOrRepAsUnmarshall), TT_X(NdrXmitOrRepAsBufferSize), TT_X(NdrXmitOrRepAsMemorySize), TT_X(NdrXmitOrRepAsFree),
    TT_X(NdrFullPointerXlatInit), TT_X(NdrFullPointerXlatFree), TT_X(NdrFullPointerQueryPointer), TT_X(NdrFullPointerQueryRefId), TT_X(NdrFullPointerInsertRefId), TT_X(NdrFullPointerFree),
    TT_X(NdrContextHandleSize), TT_X(NdrContextHandleInitialize),
    TT_X(NDRCContextMarshall), TT_X(NDRCContextUnmarshall),
    TT_X(NDRSContextMarshall), TT_X(NDRSContextMarshallEx), TT_X(NDRSContextMarshall2),
    TT_X(NDRSContextUnmarshall), TT_X(NDRSContextUnmarshallEx), TT_X(NDRSContextUnmarshall2),
    TT_X(NdrClientContextMarshall), TT_X(NdrClientContextUnmarshall),
    TT_X(NdrServerContextMarshall), TT_X(NdrServerContextNewMarshall), TT_X(NdrServerContextUnmarshall), TT_X(NdrServerContextNewUnmarshall),
    TT_X(MesEncodeIncrementalHandleCreate), TT_X(MesDecodeIncrementalHandleCreate), TT_X(MesIncrementalHandleReset),
    TT_X(MesEncodeFixedBufferHandleCreate), TT_X(MesEncodeDynBufferHandleCreate), TT_X(MesDecodeBufferHandleCreate),
    TT_X(MesBufferHandleReset), TT_X(MesHandleFree),
    TT_X(NdrMesTypeEncode2), TT_X(NdrMesTypeDecode2), TT_X(NdrMesTypeFree2), TT_X(NdrMesProcEncodeDecode),
    TT_X(NdrMesProcEncodeDecode2), TT_X(NdrMesSimpleTypeAlignSize), TT_X(NdrMesSimpleTypeEncode), TT_X(NdrMesSimpleTypeDecode),
    TT_X(NdrMesTypeAlignSize), TT_X(NdrMesTypeAlignSize2), TT_X(NdrMesTypeEncode), TT_X(NdrMesTypeDecode),
    TT_X(NdrAllocate), TT_X(NdrClearOutParameters), TT_X(NdrConvert), TT_X(NdrConvert2),
    TT_X(NdrCorrelationInitialize), TT_X(NdrCorrelationPass), TT_X(NdrCorrelationFree),
    TT_X(NdrGetUserMarshalInfo), TT_X(NdrMapCommAndFaultStatus),
    TT_X(NdrClientInitializeNew), TT_X(NdrServerInitializeNew),
    TT_X(NdrGetBuffer), TT_X(NdrFreeBuffer), TT_X(NdrSendReceive),
    TT_X(NdrProxyErrorHandler), TT_X(NdrProxyInitialize), TT_X(NdrProxyGetBuffer), TT_X(NdrProxySendReceive), TT_X(NdrProxyFreeBuffer),
    { "NdrStubInitialize", (void *)tt_rpc_ndr_sbuf_Initialize },
    { "NdrStubGetBuffer", (void *)tt_rpc_ndr_sbuf_GetBuffer },
    { "NdrStubCall", (void *)tt_rpc_ndr_sbuf_Call },
    { "NdrAsyncStubCall", (void *)tt_rpc_ndr_sbuf_AsyncCall },
    TT_X(NdrServerInitializeMarshall),
    { "NdrStubInitializeMarshall", (void *)tt_rpc_ndr_sbuf_InitializeMarshall },
    TT_X(NdrServerMarshall), TT_X(NdrServerUnmarshall),
    TT_X(NdrDcomAsyncClientCall),
    { "NdrDcomAsyncStubCall", (void *)tt_rpc_ndr_dcom_async_sbuf_Call },
    TT_X(NdrServerCall), TT_X(NdrAsyncServerCall), TT_X(NdrAsyncClientCall),
    TT_X(NdrpClientCall2),
#if TT_64
    TT_X(Ndr64AsyncClientCall),
#endif
    TT_X(CreateProxyFromTypeInfo),
    { "CreateStubFromTypeInfo", (void *)tt_rpc_CreateServerFromTypeInfo })
