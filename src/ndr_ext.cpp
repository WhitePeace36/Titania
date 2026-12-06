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
#include <pthread.h>
#include <string.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace ndr;

namespace {

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

void raise_rpc(DWORD status)
{
    api<void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *)>("kernel32", "RaiseException")(status, 0, 0, nullptr);
}

inline int16_t rd_s16(const uint8_t *p) { int16_t v; memcpy(&v, p, 2); return v; }
inline uint16_t rd_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
inline uint32_t rd_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

/* ---- helper wrappers into ndr::Eng ---- */

unsigned char *eng_marshal(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !fmt) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    Eng e(m, M_MARSHAL);
    if (!m->BufferEnd || m->BufferEnd < m->Buffer) m->BufferEnd = m->Buffer + 0x10000000u;
    if (is_ptr_val) {
        void *slot = mem;
        e.pointer((uint8_t *)&slot, fmt, true);
    } else if (is_iface_val) {
        void *slot = mem;
        e.iface((uint8_t *)&slot, fmt, true);
    } else {
        e.walk(mem, fmt);
    }
    if (e.err) raise_rpc(e.err);
    return nullptr;
}

unsigned char *eng_unmarshal(MIDL_STUB_MESSAGE_ *m, unsigned char **ppmem, const uint8_t *fmt, unsigned char must_alloc, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !ppmem || !fmt) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    Eng e(m, M_UNMARSHAL);
    e.must_alloc = must_alloc != 0;
    std::vector<LogEntry> log;
    e.log = &log;
    if (!m->BufferEnd || m->BufferEnd < m->Buffer) m->BufferEnd = m->Buffer + 0x10000000u;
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
    if (e.err) {
        e.rollback();
        raise_rpc(e.err);
    }
    return nullptr;
}

void eng_buffersize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !fmt) { raise_rpc(RPC_S_INVALID_ARG); return; }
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
    ULONG new_len = (ULONG)(uintptr_t)m->Buffer;
    m->Buffer = saved_buf;
    if (e.err) { raise_rpc(e.err); return; }
    m->BufferLength = new_len;
}

ULONG eng_memsize(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt)
{
    if (!m || !fmt) { raise_rpc(RPC_S_INVALID_ARG); return 0; }
    Eng e(m, M_UNMARSHAL);
    if (!m->BufferEnd || m->BufferEnd < m->Buffer) m->BufferEnd = m->Buffer + 0x10000000u;
    size_t sz = e.wire_memsize(fmt);
    if (!e.err && !sz) sz = e.memsize(fmt);
    if (e.err) { raise_rpc(e.err); return m->MemorySize; }
    uint64_t total = (uint64_t)m->MemorySize + (uint64_t)sz;
    if (total > 0x7FFFFFFFu) { raise_rpc(RPC_S_OUT_OF_MEMORY); return m->MemorySize; }
    m->MemorySize = (ULONG)total;
    return m->MemorySize;
}

void eng_free(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *fmt, bool is_ptr_val, bool is_iface_val)
{
    if (!m || !fmt) return;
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

/* ---- Full Pointer Translation Tables ---- */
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
FullPtrXlatImpl *fpxlat_of(void *tables)
{
    if (!tables) return nullptr;
    tt::ScopedLock l(g_ndr_handles_lock);
    if (g_live_fpxlat.find(tables) == g_live_fpxlat.end()) return nullptr;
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
    DWORD style;
    DWORD opcode;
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
MesHandle *mes_of(void *h)
{
    if (!h) return nullptr;
    tt::ScopedLock l(g_ndr_handles_lock);
    if (g_live_mes.find(h) == g_live_mes.end()) return nullptr;
    MesHandle *m = (MesHandle *)h;
    return m->magic == MES_MAGIC ? m : nullptr;
}
void register_mes(MesHandle *h)
{
    tt::ScopedLock l(g_ndr_handles_lock);
    g_live_mes.insert(h);
}

/* ---- Proxy / Stub structures (matching rpcproxy.cpp) ---- */
struct CInterfaceStubHeader_ { const GUID *piid; const void *pServerInfo; ULONG DispatchTableCount; const void *pDispatchTable; };
struct CInterfaceStubVtbl_ { CInterfaceStubHeader_ header; void *vtbl[10]; };
struct CStdStubBuffer_ { const void *lpVtbl; LONG RefCount; tt::IUnknown *pvServerObject; const void *pCallFactoryVtbl; const GUID *pAsyncIID;
                         void *pPSFactory; const void *pRMBVtbl; };
struct CStdProxyBuffer_ { const void *lpVtbl; LONG RefCount; tt::IUnknown *pBaseProxy; IRpcChannelBuffer_ *pChannel; };
struct ProxyObject_ { const void *lpVtbl; CStdProxyBuffer_ *owner; };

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
constexpr ULONG RPC_ASYNC_SIG = 0x43595341; /* 'ASYC' */

} // namespace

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

/* ================================================================== Simple Type */

static WINAPI void tt_NdrSimpleTypeMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, unsigned char fc)
{
    if (!m || !mem) { raise_rpc(RPC_S_INVALID_ARG); return; }
    Eng e(m, M_MARSHAL);
    if (!m->BufferEnd || m->BufferEnd < m->Buffer) m->BufferEnd = m->Buffer + 0x10000000u;
    e.base(mem, fc);
    if (e.err) raise_rpc(e.err);
}
static WINAPI void tt_NdrSimpleTypeUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, unsigned char fc)
{
    if (!m || !mem) { raise_rpc(RPC_S_INVALID_ARG); return; }
    Eng e(m, M_UNMARSHAL);
    if (!m->BufferEnd || m->BufferEnd < m->Buffer) m->BufferEnd = m->Buffer + 0x10000000u;
    e.base(mem, fc);
    if (e.err) raise_rpc(e.err);
}

/* ================================================================== Pointer */

static WINAPI unsigned char *tt_NdrPointerMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, true, false); }
static WINAPI unsigned char *tt_NdrPointerUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, true, false); }
static WINAPI void tt_NdrPointerBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, true, false); }
static WINAPI ULONG tt_NdrPointerMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrPointerFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, true, false); }

/* ================================================================== Structures */

static WINAPI unsigned char *tt_NdrSimpleStructMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrSimpleStructUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrSimpleStructBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrSimpleStructMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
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

/* ================================================================== Arrays */

static WINAPI unsigned char *tt_NdrFixedArrayMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrFixedArrayUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrFixedArrayBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrFixedArrayMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrFixedArrayFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrConformantArrayMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrConformantArrayUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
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
static WINAPI unsigned char *tt_NdrNonConformantStringUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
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
static WINAPI void tt_NdrByteCountPointerBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI void tt_NdrByteCountPointerFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrUserMarshalMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, false); }
static WINAPI unsigned char *tt_NdrUserMarshalUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }
static WINAPI void tt_NdrUserMarshalBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, false); }
static WINAPI ULONG tt_NdrUserMarshalMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrUserMarshalFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, false); }

static WINAPI unsigned char *tt_NdrInterfacePointerMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { return eng_marshal(m, mem, f, false, true); }
static WINAPI unsigned char *tt_NdrInterfacePointerUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, true); }
static WINAPI void tt_NdrInterfacePointerBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_buffersize(m, mem, f, false, true); }
static WINAPI ULONG tt_NdrInterfacePointerMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f) { return eng_memsize(m, f); }
static WINAPI void tt_NdrInterfacePointerFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f) { eng_free(m, mem, f, false, true); }

static WINAPI unsigned char *tt_NdrRangeUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma) { return eng_unmarshal(m, pp, f, ma, false, false); }

/* ================================================================== Xmit / RepAs */

static WINAPI unsigned char *tt_NdrXmitOrRepAsMarshall(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    const uint8_t *xf = nullptr;
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, &xf);
    if (!q || !q->pfnTranslateToXmit) { raise_rpc(RPC_S_INTERNAL_ERROR); return nullptr; }
    m->pPresentedType = mem;
    m->pTransmitType = nullptr;
    q->pfnTranslateToXmit(m);
    eng_marshal(m, m->pTransmitType, xf, false, false);
    if (q->pfnFreeXmit) q->pfnFreeXmit(m);
    m->pTransmitType = nullptr;
    return nullptr;
}
static WINAPI unsigned char *tt_NdrXmitOrRepAsUnmarshall(MIDL_STUB_MESSAGE_ *m, unsigned char **pp, const uint8_t *f, unsigned char ma)
{
    const uint8_t *xf = nullptr;
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, &xf);
    if (!q || !q->pfnTranslateFromXmit || !pp) { raise_rpc(RPC_S_INTERNAL_ERROR); return nullptr; }
    uint16_t pres_sz = rd_u16(f + 4);
    if (ma || !*pp) {
        *pp = (unsigned char *)(m->pfnAllocate ? m->pfnAllocate(pres_sz ? pres_sz : 1) : tt_heap_alloc(pres_sz ? pres_sz : 1, true));
        if (!*pp) { raise_rpc(RPC_S_OUT_OF_MEMORY); return nullptr; }
        memset(*pp, 0, pres_sz);
    }
    unsigned char *xmit = nullptr;
    eng_unmarshal(m, &xmit, xf, 1, false, false);
    m->pPresentedType = *pp;
    m->pTransmitType = xmit;
    q->pfnTranslateFromXmit(m);
    if (q->pfnFreeXmit) q->pfnFreeXmit(m);
    else if (xmit) { if (m->pfnFree) m->pfnFree(xmit); else tt_heap_free(xmit); }
    m->pTransmitType = nullptr;
    return nullptr;
}
static WINAPI void tt_NdrXmitOrRepAsBufferSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    const uint8_t *xf = nullptr;
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, &xf);
    if (!q || !q->pfnTranslateToXmit) { raise_rpc(RPC_S_INTERNAL_ERROR); return; }
    m->pPresentedType = mem;
    m->pTransmitType = nullptr;
    q->pfnTranslateToXmit(m);
    eng_buffersize(m, m->pTransmitType, xf, false, false);
    if (q->pfnFreeXmit) q->pfnFreeXmit(m);
    m->pTransmitType = nullptr;
}
static WINAPI ULONG tt_NdrXmitOrRepAsMemorySize(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    const uint8_t *xf = nullptr;
    if (!xmit_entry(m, f, &xf)) { raise_rpc(RPC_S_INTERNAL_ERROR); return 0; }
    uint16_t pres_sz = rd_u16(f + 4);
    eng_memsize(m, xf);
    m->MemorySize += pres_sz;
    return m->MemorySize;
}
static WINAPI void tt_NdrXmitOrRepAsFree(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    const XMIT_ROUTINE_QUINTUPLE_ *q = xmit_entry(m, f, nullptr);
    if (q && q->pfnFreeInst && mem) {
        m->pPresentedType = mem;
        q->pfnFreeInst(m);
    }
}

/* ================================================================== Full Pointer Xlat Tables */

static WINAPI void *tt_NdrFullPointerXlatInit(ULONG num_ptrs, ULONG xlat_side)
{
    (void)num_ptrs;
    FullPtrXlatImpl *t = new FullPtrXlatImpl;
    t->ref_to_ptr_table = &t->by_id;
    t->ptr_to_ref_table = &t->by_ptr;
    t->next_ref_id = 1;
    t->xlat_side = xlat_side;
    t->magic = FPXLAT_MAGIC;
    {
        tt::ScopedLock l(g_ndr_handles_lock);
        g_live_fpxlat.insert(t);
    }
    return t;
}
static WINAPI void tt_NdrFullPointerXlatFree(void *tables)
{
    if (!tables) return;
    FullPtrXlatImpl *t = nullptr;
    {
        tt::ScopedLock l(g_ndr_handles_lock);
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
    FullPtrXlatImpl *t = fpxlat_of(tables);
    if (!t || !ptr) { if (ref_id) *ref_id = 0; return 1; }
    auto it = t->by_ptr.find(ptr);
    if (it != t->by_ptr.end()) {
        if (ref_id) *ref_id = it->second.ref_id;
        int already = (it->second.state & query_type) != 0;
        it->second.state |= query_type;
        t->by_id[it->second.ref_id].state = it->second.state;
        return already;
    }
    ULONG id = t->next_ref_id++;
    FullPtrEntry ent = { ptr, id, query_type };
    t->by_ptr[ptr] = ent;
    t->by_id[id] = ent;
    if (ref_id) *ref_id = id;
    return 0;
}
static WINAPI int tt_NdrFullPointerQueryRefId(void *tables, ULONG ref_id, unsigned char query_type, void **pp)
{
    FullPtrXlatImpl *t = fpxlat_of(tables);
    if (!t || !ref_id) { if (pp) *pp = nullptr; return 1; }
    auto it = t->by_id.find(ref_id);
    if (it != t->by_id.end()) {
        if (pp) *pp = it->second.ptr;
        int already = (it->second.state & query_type) != 0;
        it->second.state |= query_type;
        if (it->second.ptr) t->by_ptr[it->second.ptr].state = it->second.state;
        return already;
    }
    if (pp) *pp = nullptr;
    FullPtrEntry ent = { nullptr, ref_id, query_type };
    t->by_id[ref_id] = ent;
    return 0;
}
static WINAPI void tt_NdrFullPointerInsertRefId(void *tables, ULONG ref_id, void *ptr)
{
    FullPtrXlatImpl *t = fpxlat_of(tables);
    if (!t || !ref_id) return;
    uint8_t st = 0;
    auto it = t->by_id.find(ref_id);
    if (it != t->by_id.end()) st = it->second.state;
    FullPtrEntry ent = { ptr, ref_id, st };
    t->by_id[ref_id] = ent;
    if (ptr) t->by_ptr[ptr] = ent;
}
static WINAPI int tt_NdrFullPointerFree(void *tables, void *ptr)
{
    FullPtrXlatImpl *t = fpxlat_of(tables);
    if (!t || !ptr) return 0;
    auto it = t->by_ptr.find(ptr);
    if (it == t->by_ptr.end()) return 1;
    if (it->second.state & 0x08 /* FULL_POINTER_FREED */) return 0;
    it->second.state |= 0x08;
    t->by_id[it->second.ref_id].state |= 0x08;
    return 1;
}

/* ================================================================== Context Handles */

static WINAPI void tt_NdrContextHandleSize(MIDL_STUB_MESSAGE_ *m, unsigned char *mem, const uint8_t *f)
{
    (void)mem; (void)f;
    if (!m) { raise_rpc(RPC_S_INVALID_ARG); return; }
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
        /* fallback standalone context handle outside an active server call */
        s = (NDR_SCONTEXT_ *)tt_heap_alloc(sizeof(NDR_SCONTEXT_), true);
        if (!s) raise_rpc(RPC_S_OUT_OF_MEMORY);
    }
    return s;
}
static WINAPI void tt_NDRCContextMarshall(void *cctx, void *buff)
{
    if (!buff) { raise_rpc(RPC_S_INVALID_ARG); return; }
    tt_rpc_cctx_marshal(cctx, (uint8_t *)buff);
}
static WINAPI void tt_NDRCContextUnmarshall(void **cctx, void *binding, void *buff, ULONG data_rep)
{
    (void)data_rep;
    if (!cctx || !buff) { raise_rpc(RPC_S_INVALID_ARG); return; }
    DWORD st = tt_rpc_cctx_unmarshal(cctx, binding, (const uint8_t *)buff);
    if (st) raise_rpc(st);
}
static WINAPI void tt_NDRSContextMarshall2(void *binding, NDR_SCONTEXT_ *sctx, void *buff, void (WINAPI *rundown)(void *), void *guard, ULONG flags)
{
    (void)binding; (void)guard; (void)flags;
    if (!buff) { raise_rpc(RPC_S_INVALID_ARG); return; }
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
static WINAPI NDR_SCONTEXT_ *tt_NDRSContextUnmarshall2(void *binding, void *buff, ULONG data_rep, void *guard, ULONG flags)
{
    (void)binding; (void)data_rep; (void)guard; (void)flags;
    uint8_t zero[20] = {};
    DWORD st = 0;
    NDR_SCONTEXT_ *s = tt_rpc_sctx_unmarshal(buff ? (const uint8_t *)buff : zero, buff != nullptr, &st);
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
    if (!m) { raise_rpc(RPC_S_INVALID_ARG); return; }
    if (fcheck && !ctx) { raise_rpc(RPC_X_SS_IN_NULL_CONTEXT); return; }
    m->Buffer = (uint8_t *)(((uintptr_t)m->Buffer + 3u) & ~(uintptr_t)3u);
    tt_rpc_cctx_marshal(ctx, m->Buffer);
    m->Buffer += 20;
}
static WINAPI void tt_NdrClientContextUnmarshall(MIDL_STUB_MESSAGE_ *m, void **pctx, void *bind)
{
    if (!m || !pctx) { raise_rpc(RPC_S_INVALID_ARG); return; }
    m->Buffer = (uint8_t *)(((uintptr_t)m->Buffer + 3u) & ~(uintptr_t)3u);
    DWORD st = tt_rpc_cctx_unmarshal(pctx, bind, m->Buffer);
    m->Buffer += 20;
    if (st) raise_rpc(st);
}
static WINAPI void tt_NdrServerContextMarshall(MIDL_STUB_MESSAGE_ *m, NDR_SCONTEXT_ *sctx, void (WINAPI *rundown)(void *))
{
    if (!m) { raise_rpc(RPC_S_INVALID_ARG); return; }
    m->Buffer = (uint8_t *)(((uintptr_t)m->Buffer + 3u) & ~(uintptr_t)3u);
    tt_NDRSContextMarshall(sctx, m->Buffer, rundown);
    m->Buffer += 20;
}
static WINAPI void tt_NdrServerContextNewMarshall(MIDL_STUB_MESSAGE_ *m, NDR_SCONTEXT_ *sctx, void (WINAPI *rundown)(void *), const uint8_t *f)
{
    (void)f;
    tt_NdrServerContextMarshall(m, sctx, rundown);
}
static WINAPI NDR_SCONTEXT_ *tt_NdrServerContextUnmarshall(MIDL_STUB_MESSAGE_ *m)
{
    if (!m) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    m->Buffer = (uint8_t *)(((uintptr_t)m->Buffer + 3u) & ~(uintptr_t)3u);
    NDR_SCONTEXT_ *s = tt_NDRSContextUnmarshall(m->Buffer, m->RpcMsg ? m->RpcMsg->DataRepresentation : 0x10);
    m->Buffer += 20;
    return s;
}
static WINAPI NDR_SCONTEXT_ *tt_NdrServerContextNewUnmarshall(MIDL_STUB_MESSAGE_ *m, const uint8_t *f)
{
    (void)f;
    return tt_NdrServerContextUnmarshall(m);
}

/* ================================================================== NDR Pickling / Serialization (Mes*) */

static WINAPI LONG tt_MesEncodeIncrementalHandleCreate(void *state, MIDL_ES_ALLOC_ alloc_fn, MIDL_ES_WRITE_ write_fn, void **phandle)
{
    if (!phandle || !alloc_fn || !write_fn) return RPC_S_INVALID_ARG;
    MesHandle *h = new MesHandle{};
    h->magic = MES_MAGIC;
    h->style = MES_INCREMENTAL_HANDLE_;
    h->opcode = MES_ENCODE_;
    h->user_state = state;
    h->alloc_fn = alloc_fn;
    h->write_fn = write_fn;
    register_mes(h);
    *phandle = h;
    return RPC_S_OK;
}
static WINAPI LONG tt_MesDecodeIncrementalHandleCreate(void *state, MIDL_ES_READ_ read_fn, void **phandle)
{
    if (!phandle || !read_fn) return RPC_S_INVALID_ARG;
    MesHandle *h = new MesHandle{};
    h->magic = MES_MAGIC;
    h->style = MES_INCREMENTAL_HANDLE_;
    h->opcode = MES_DECODE_;
    h->user_state = state;
    h->read_fn = read_fn;
    register_mes(h);
    *phandle = h;
    return RPC_S_OK;
}
static WINAPI LONG tt_MesIncrementalHandleReset(void *handle, void *state, MIDL_ES_ALLOC_ alloc_fn, MIDL_ES_WRITE_ write_fn, MIDL_ES_READ_ read_fn, ULONG opcode)
{
    MesHandle *h = mes_of(handle);
    if (!h || h->style != MES_INCREMENTAL_HANDLE_) return RPC_S_INVALID_ARG;
    if (opcode > MES_ENCODE_NDR64_) return RPC_S_INVALID_ARG;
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
    if (!phandle || !buf || !encoded_size || ((uintptr_t)buf & 7u) || buf_size < 16) return RPC_S_INVALID_ARG;
    MesHandle *h = new MesHandle{};
    h->magic = MES_MAGIC;
    h->style = MES_FIXED_BUFFER_HANDLE_;
    h->opcode = MES_ENCODE_;
    h->fixed_buf = buf;
    h->buf_size = buf_size;
    h->encoded_size = encoded_size;
    *encoded_size = 0;
    register_mes(h);
    *phandle = h;
    return RPC_S_OK;
}
static WINAPI LONG tt_MesEncodeDynBufferHandleCreate(char **pbuf, ULONG *encoded_size, void **phandle)
{
    if (!phandle || !pbuf || !encoded_size) return RPC_S_INVALID_ARG;
    MesHandle *h = new MesHandle{};
    h->magic = MES_MAGIC;
    h->style = MES_DYNAMIC_BUFFER_HANDLE_;
    h->opcode = MES_ENCODE_;
    h->dyn_buf = pbuf;
    h->encoded_size = encoded_size;
    *encoded_size = 0;
    register_mes(h);
    *phandle = h;
    return RPC_S_OK;
}
static WINAPI LONG tt_MesDecodeBufferHandleCreate(char *buf, ULONG buf_size, void **phandle)
{
    if (!phandle || !buf || ((uintptr_t)buf & 7u)) return RPC_S_INVALID_ARG;
    MesHandle *h = new MesHandle{};
    h->magic = MES_MAGIC;
    h->style = MES_FIXED_BUFFER_HANDLE_;
    h->opcode = MES_DECODE_;
    h->fixed_buf = buf;
    h->buf_size = buf_size;
    register_mes(h);
    *phandle = h;
    return RPC_S_OK;
}
static WINAPI LONG tt_MesBufferHandleReset(void *handle, ULONG style, ULONG opcode, char **pbuf, ULONG buf_size, ULONG *encoded_size)
{
    MesHandle *h = mes_of(handle);
    if (!h) return RPC_S_INVALID_ARG;
    if (opcode > MES_ENCODE_NDR64_) return RPC_S_INVALID_ARG;
    if (style != MES_FIXED_BUFFER_HANDLE_ && style != MES_DYNAMIC_BUFFER_HANDLE_) return RPC_S_INVALID_ARG;
    h->style = style;
    h->opcode = opcode;
    h->buf_size = buf_size;
    h->encoded_size = encoded_size;
    h->decode_pos = 0;
    h->header_done = false;
    if (style == MES_FIXED_BUFFER_HANDLE_) {
        if (!pbuf || !*pbuf || ((uintptr_t)*pbuf & 7u)) return RPC_S_INVALID_ARG;
        h->fixed_buf = *pbuf;
        h->dyn_buf = nullptr;
    } else {
        if (!pbuf || !encoded_size) return RPC_S_INVALID_ARG;
        h->dyn_buf = pbuf;
        h->fixed_buf = nullptr;
    }
    if (encoded_size && opcode != MES_DECODE_) *encoded_size = 0;
    return RPC_S_OK;
}
static WINAPI LONG tt_MesHandleFree(void *handle)
{
    if (!handle) return RPC_S_OK;
    MesHandle *h = nullptr;
    {
        tt::ScopedLock l(g_ndr_handles_lock);
        auto it = g_live_mes.find(handle);
        if (it == g_live_mes.end()) return RPC_S_OK;
        g_live_mes.erase(it);
        h = (MesHandle *)handle;
        h->magic = 0;
    }
    delete h;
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

static WINAPI void tt_NdrMesTypeEncode2(void *handle, const void *pickling_info, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, const void *obj)
{
    (void)pickling_info;
    MesHandle *h = mes_of(handle);
    if (!h || !desc || !fmt || !obj || h->opcode == MES_DECODE_) { raise_rpc(RPC_S_INVALID_ARG); return; }
    MIDL_STUB_MESSAGE_ sm;
    RPC_MESSAGE_ rm;
    init_mes_stub_msg(sm, rm, desc, true);
    /* Size the payload first */
    eng_buffersize(&sm, (unsigned char *)obj, fmt, false, false);
    ULONG payload_len = (sm.BufferLength + 7u) & ~7u;
    ULONG hdr_len = h->header_done ? 8u : 16u;
    ULONG total = hdr_len + payload_len;
    char *out = nullptr;
    if (h->style == MES_FIXED_BUFFER_HANDLE_) {
        ULONG used = h->encoded_size ? *h->encoded_size : 0;
        if (used + total > h->buf_size) { raise_rpc(RPC_S_OUT_OF_MEMORY); return; }
        out = h->fixed_buf + used;
    } else if (h->style == MES_DYNAMIC_BUFFER_HANDLE_) {
        ULONG used = h->encoded_size ? *h->encoded_size : 0;
        char *nb = (char *)(desc->pfnAllocate ? desc->pfnAllocate(used + total) : tt_heap_alloc(used + total, true));
        if (!nb) { raise_rpc(RPC_S_OUT_OF_MEMORY); return; }
        if (used && *h->dyn_buf) {
            memcpy(nb, *h->dyn_buf, used);
            if (desc->pfnFree) desc->pfnFree(*h->dyn_buf); else tt_heap_free(*h->dyn_buf);
        }
        *h->dyn_buf = nb;
        out = nb + used;
    } else {
        unsigned int req = total;
        h->alloc_fn(h->user_state, &out, &req);
        if (!out || req < total) { raise_rpc(RPC_S_OUT_OF_MEMORY); return; }
    }
    memset(out, 0, total);
    uint8_t *p = (uint8_t *)out;
    if (!h->header_done) {
        /* Standard DCE pickling common header (version 1, little-endian, 8-byte header, filler 0xCCCCCCCC) */
        p[0] = 0x01; p[1] = 0x10; p[2] = 0x08; p[3] = 0x00;
        p[4] = 0xCC; p[5] = 0xCC; p[6] = 0xCC; p[7] = 0xCC;
        p += 8;
        h->header_done = true;
    }
    /* Type header: 4-byte object buffer length + 4-byte filler */
    memcpy(p, &payload_len, 4);
    memset(p + 4, 0, 4);
    p += 8;
    sm.Buffer = sm.BufferStart = p;
    sm.BufferEnd = p + payload_len;
    eng_marshal(&sm, (unsigned char *)obj, fmt, false, false);
    if (h->style == MES_INCREMENTAL_HANDLE_) {
        h->write_fn(h->user_state, out, total);
    } else if (h->encoded_size) {
        *h->encoded_size += total;
    }
}

static WINAPI void tt_NdrMesTypeDecode2(void *handle, const void *pickling_info, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, void *obj)
{
    (void)pickling_info;
    MesHandle *h = mes_of(handle);
    if (!h || !desc || !fmt || !obj || h->opcode != MES_DECODE_) { raise_rpc(RPC_S_INVALID_ARG); return; }
    MIDL_STUB_MESSAGE_ sm;
    RPC_MESSAGE_ rm;
    init_mes_stub_msg(sm, rm, desc, false);
    char *in_buf = nullptr;
    ULONG avail = 0;
    if (h->style == MES_INCREMENTAL_HANDLE_) {
        unsigned int want = h->header_done ? 8u : 16u;
        h->read_fn(h->user_state, &in_buf, &want);
        if (!in_buf || want < (h->header_done ? 8u : 16u)) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
        uint8_t *hp = (uint8_t *)in_buf;
        if (!h->header_done) {
            if (hp[0] != 1) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
            hp += 8;
            h->header_done = true;
        }
        ULONG payload_len = rd_u32(hp);
        unsigned int pw = payload_len;
        char *pbuf = nullptr;
        h->read_fn(h->user_state, &pbuf, &pw);
        if (!pbuf || pw < payload_len) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
        sm.Buffer = sm.BufferStart = (uint8_t *)pbuf;
        sm.BufferEnd = sm.Buffer + payload_len;
    } else {
        if (!h->fixed_buf || h->decode_pos > h->buf_size) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
        in_buf = h->fixed_buf + h->decode_pos;
        avail = h->buf_size - h->decode_pos;
        ULONG need_hdr = h->header_done ? 8u : 16u;
        if (avail < need_hdr) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
        uint8_t *hp = (uint8_t *)in_buf;
        if (!h->header_done) {
            if (hp[0] != 1) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
            hp += 8;
            h->header_done = true;
            h->decode_pos += 8;
            avail -= 8;
        }
        ULONG payload_len = rd_u32(hp);
        h->decode_pos += 8;
        avail -= 8;
        if (payload_len > avail) { raise_rpc(RPC_X_BAD_STUB_DATA); return; }
        sm.Buffer = sm.BufferStart = (uint8_t *)(h->fixed_buf + h->decode_pos);
        sm.BufferEnd = sm.Buffer + payload_len;
        h->decode_pos += payload_len;
    }
    unsigned char *dst = (unsigned char *)obj;
    eng_unmarshal(&sm, &dst, fmt, 0, false, false);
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

#if TT_64
static WINAPI void tt_NdrMesProcEncodeDecode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    MesHandle *h = mes_of(handle);
    if (!h || !desc || !fmt) { raise_rpc(RPC_S_INVALID_ARG); return; }
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, fmt);
    void *obj = __builtin_va_arg(ap, void *);
    __builtin_ms_va_end(ap);
    if (!obj) return;
    if (h->opcode == MES_DECODE_) tt_NdrMesTypeDecode2(handle, nullptr, desc, fmt, obj);
    else tt_NdrMesTypeEncode2(handle, nullptr, desc, fmt, obj);
}
#else
static __attribute__((cdecl)) void tt_NdrMesProcEncodeDecode(void *handle, const MIDL_STUB_DESC_ *desc, const uint8_t *fmt, ...)
{
    MesHandle *h = mes_of(handle);
    if (!h || !desc || !fmt) { raise_rpc(RPC_S_INVALID_ARG); return; }
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    void *obj = __builtin_va_arg(ap, void *);
    __builtin_va_end(ap);
    if (!obj) return;
    if (h->opcode == MES_DECODE_) tt_NdrMesTypeDecode2(handle, nullptr, desc, fmt, obj);
    else tt_NdrMesTypeEncode2(handle, nullptr, desc, fmt, obj);
}
#endif

/* ================================================================== NDR /Os Runtime Helpers */

static WINAPI void *tt_NdrAllocate(MIDL_STUB_MESSAGE_ *m, size_t len)
{
    void *p = (m && m->pfnAllocate) ? m->pfnAllocate(len ? len : 1) : tt_heap_alloc(len ? len : 1, false);
    if (!p) raise_rpc(RPC_S_OUT_OF_MEMORY);
    return p;
}

static WINAPI void tt_NdrClearOutParameters(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt, void *arg)
{
    if (!m || !fmt || !arg) return;
    Eng e(m, M_FREE);
    uint32_t sz = e.memsize(fmt);
    if (*fmt >= FC_RP && *fmt <= FC_FP) {
        void *slot = arg;
        e.pointer((uint8_t *)&slot, fmt, true);
    } else if (sz) {
        memset(arg, 0, sz);
    }
}

static WINAPI void tt_NdrConvert2(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt, LONG nparams)
{
    /* Little-endian NDR20 on x86/x86_64: native data representation (0x10) needs no byte-swap */
    (void)fmt; (void)nparams;
    if (!m || !m->RpcMsg) return;
    if ((m->RpcMsg->DataRepresentation & 0x0000FFFFu) == 0x00000010u) return;
    TT_TRACE("NdrConvert2: non-native data representation 0x%08lx\n", (unsigned long)m->RpcMsg->DataRepresentation);
}
static WINAPI void tt_NdrConvert(MIDL_STUB_MESSAGE_ *m, const uint8_t *fmt)
{
    tt_NdrConvert2(m, fmt, 0);
}

struct CorrInfo_ { uint8_t *mem; ULONG size; ULONG flags; };
static WINAPI void tt_NdrCorrelationInitialize(MIDL_STUB_MESSAGE_ *m, void *mem, ULONG size, ULONG flags)
{
    if (!m) return;
    if (mem && size >= sizeof(CorrInfo_)) {
        CorrInfo_ *ci = (CorrInfo_ *)mem;
        ci->mem = (uint8_t *)mem;
        ci->size = size;
        ci->flags = flags;
        m->pCorrInfo = ci;
    } else {
        m->pCorrInfo = nullptr;
    }
}
static WINAPI void tt_NdrCorrelationPass(MIDL_STUB_MESSAGE_ *m)
{
    if (!m) return;
    /* Correlation validation is enforced inline by ndr::Eng */
    (void)m->pCorrInfo;
}
static WINAPI void tt_NdrCorrelationFree(MIDL_STUB_MESSAGE_ *m)
{
    if (!m) return;
    m->pCorrInfo = nullptr;
}

static WINAPI LONG tt_NdrGetUserMarshalInfo(ULONG *pFlags, ULONG info_level, NDR_USER_MARSHAL_INFO_ *info)
{
    if (!pFlags || !info) return RPC_S_INVALID_ARG;
    if (info_level != 1) return RPC_S_INVALID_ARG;
    memset(info, 0, sizeof *info);
    info->InformationLevel = 1;
    USER_MARSHAL_CB_ *cb = (USER_MARSHAL_CB_ *)pFlags;
    if (cb->Signature == 0x55534D43u /* USER_MARSHAL_CB_SIGNATURE */ && cb->pStubMsg) {
        MIDL_STUB_MESSAGE_ *sm = cb->pStubMsg;
        info->Level1.Buffer = sm->Buffer;
        info->Level1.BufferSize = (sm->BufferEnd && sm->Buffer && sm->BufferEnd >= sm->Buffer)
            ? (ULONG)(sm->BufferEnd - sm->Buffer) : sm->BufferLength;
        info->Level1.pfnAllocate = sm->pfnAllocate;
        info->Level1.pfnFree = sm->pfnFree;
        info->Level1.pRpcChannelBuffer = sm->pRpcChannelBuffer;
    }
    return RPC_S_OK;
}

static WINAPI LONG tt_NdrMapCommAndFaultStatus(MIDL_STUB_MESSAGE_ *m, ULONG *comm, ULONG *fault, LONG status)
{
    (void)m;
    bool is_comm = (status == (LONG)RPC_S_SERVER_UNAVAILABLE || status == (LONG)RPC_S_CALL_FAILED ||
                    status == (LONG)RPC_S_PROTOCOL_ERROR || status == (LONG)RPC_S_INVALID_BINDING ||
                    status == (LONG)RPC_S_NO_ENDPOINT_FOUND);
    if (is_comm) {
        if (comm) { *comm = (ULONG)status; return RPC_S_OK; }
    } else {
        if (fault) { *fault = (ULONG)status; return RPC_S_OK; }
    }
    return status;
}

static WINAPI void tt_NdrClientInitializeNew(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc, unsigned int proc_num)
{
    if (!msg || !sm || !desc) { raise_rpc(RPC_S_INVALID_ARG); return; }
    memset(msg, 0, sizeof *msg);
    memset(sm, 0, sizeof *sm);
    msg->RpcInterfaceInformation = (void *)desc->RpcInterfaceInformation;
    msg->ProcNum = proc_num | 0x8000u; /* RPC_FLAGS_VALID_BIT */
    msg->DataRepresentation = 0x00000010u;
    sm->RpcMsg = msg;
    sm->StubDesc = desc;
    sm->pfnAllocate = desc->pfnAllocate;
    sm->pfnFree = desc->pfnFree;
    sm->IsClient = 1;
    if (desc->fCheckBounds) sm->bits |= 0x80u;
}
static WINAPI unsigned char *tt_NdrServerInitializeNew(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc)
{
    if (!msg || !sm || !desc) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    memset(sm, 0, sizeof *sm);
    sm->RpcMsg = msg;
    sm->StubDesc = desc;
    sm->pfnAllocate = desc->pfnAllocate;
    sm->pfnFree = desc->pfnFree;
    sm->IsClient = 0;
    sm->Buffer = sm->BufferStart = (uint8_t *)msg->Buffer;
    sm->BufferEnd = sm->Buffer ? sm->Buffer + msg->BufferLength : nullptr;
    sm->BufferLength = msg->BufferLength;
    return sm->Buffer;
}
static WINAPI unsigned char *tt_NdrGetBuffer(MIDL_STUB_MESSAGE_ *sm, ULONG len, void *handle)
{
    if (!sm || !sm->RpcMsg) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    sm->RpcMsg->Handle = handle;
    sm->RpcMsg->BufferLength = len;
    sm->BufferLength = len;
    LONG st = api<LONG (WINAPI *)(RPC_MESSAGE_ *)>("rpcrt4", "I_RpcGetBuffer")(sm->RpcMsg);
    if (st) { raise_rpc((DWORD)st); return nullptr; }
    sm->Buffer = sm->BufferStart = (uint8_t *)sm->RpcMsg->Buffer;
    sm->BufferEnd = sm->Buffer + len;
    return sm->Buffer;
}
static WINAPI void tt_NdrFreeBuffer(MIDL_STUB_MESSAGE_ *sm)
{
    if (!sm || !sm->RpcMsg) return;
    api<LONG (WINAPI *)(RPC_MESSAGE_ *)>("rpcrt4", "I_RpcFreeBuffer")(sm->RpcMsg);
    sm->Buffer = sm->BufferStart = sm->BufferEnd = nullptr;
}
static WINAPI unsigned char *tt_NdrSendReceive(MIDL_STUB_MESSAGE_ *sm, unsigned char *buf_end)
{
    if (!sm || !sm->RpcMsg) { raise_rpc(RPC_S_INVALID_ARG); return nullptr; }
    if (buf_end && sm->BufferStart && buf_end >= sm->BufferStart)
        sm->RpcMsg->BufferLength = (unsigned)(buf_end - sm->BufferStart);
    DWORD fault = 0;
    DWORD st = tt_rpc_send_receive(sm->RpcMsg->Handle, sm->RpcMsg, &fault);
    if (st) { raise_rpc(st); return nullptr; }
    if (fault) { raise_rpc(fault); return nullptr; }
    sm->Buffer = sm->BufferStart = (uint8_t *)sm->RpcMsg->Buffer;
    sm->BufferEnd = sm->Buffer ? sm->Buffer + sm->RpcMsg->BufferLength : nullptr;
    sm->BufferLength = sm->RpcMsg->BufferLength;
    return sm->Buffer;
}

/* ================================================================== Proxy / Stub Buffer Helpers */

static WINAPI HRESULT tt_NdrProxyErrorHandler(DWORD code)
{
    if ((LONG)code < 0) return (HRESULT)code;
    if (!code) return (HRESULT)0x8000FFFF;
    return (HRESULT)(0x80070000u | (code & 0xFFFFu));
}

static WINAPI void tt_NdrProxyInitialize(void *This, RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc, unsigned int proc_num)
{
    tt_NdrClientInitializeNew(msg, sm, desc, proc_num);
    if (This) {
        ProxyObject_ *po = (ProxyObject_ *)This;
        if (po->owner && po->owner->pChannel) {
            sm->pRpcChannelBuffer = po->owner->pChannel;
            sm->pRpcChannelBuffer->GetDestCtx(&sm->dwDestContext, &sm->pvDestContext);
        }
    }
}
static WINAPI void tt_NdrProxyGetBuffer(void *This, MIDL_STUB_MESSAGE_ *sm)
{
    if (!This || !sm || !sm->RpcMsg || !sm->pRpcChannelBuffer) { raise_rpc(RPC_S_INVALID_ARG); return; }
    const GUID *piid = ((const GUID *const *)(*(void **)This))[-1];
    sm->RpcMsg->BufferLength = sm->BufferLength;
    HRESULT hr = sm->pRpcChannelBuffer->GetBuffer(sm->RpcMsg, *piid);
    if (hr < 0) { raise_rpc((DWORD)hr); return; }
    sm->Buffer = sm->BufferStart = (uint8_t *)sm->RpcMsg->Buffer;
    sm->BufferEnd = sm->Buffer + sm->RpcMsg->BufferLength;
}
static WINAPI void tt_NdrProxySendReceive(void *This, MIDL_STUB_MESSAGE_ *sm)
{
    (void)This;
    if (!sm || !sm->RpcMsg || !sm->pRpcChannelBuffer) { raise_rpc(RPC_S_INVALID_ARG); return; }
    if (sm->Buffer && sm->BufferStart && sm->Buffer >= sm->BufferStart)
        sm->RpcMsg->BufferLength = (unsigned)(sm->Buffer - sm->BufferStart);
    ULONG status = 0;
    HRESULT hr = sm->pRpcChannelBuffer->SendReceive(sm->RpcMsg, &status);
    if (hr < 0) { raise_rpc(status ? status : (DWORD)hr); return; }
    sm->Buffer = sm->BufferStart = (uint8_t *)sm->RpcMsg->Buffer;
    sm->BufferEnd = sm->Buffer ? sm->Buffer + sm->RpcMsg->BufferLength : nullptr;
    sm->BufferLength = sm->RpcMsg->BufferLength;
}
static WINAPI void tt_NdrProxyFreeBuffer(void *This, MIDL_STUB_MESSAGE_ *sm)
{
    (void)This;
    if (!sm || !sm->RpcMsg || !sm->pRpcChannelBuffer) return;
    if (sm->RpcMsg->Buffer) sm->pRpcChannelBuffer->FreeBuffer(sm->RpcMsg);
    sm->Buffer = sm->BufferStart = sm->BufferEnd = nullptr;
}

static WINAPI void tt_rpc_ndr_sbuf_Initialize(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm, const MIDL_STUB_DESC_ *desc, IRpcChannelBuffer_ *chan)
{
    tt_NdrServerInitializeNew(msg, sm, desc);
    sm->pRpcChannelBuffer = chan;
    if (chan) chan->GetDestCtx(&sm->dwDestContext, &sm->pvDestContext);
}
static WINAPI void tt_rpc_ndr_sbuf_GetBuffer(void *sbuf, IRpcChannelBuffer_ *chan, MIDL_STUB_MESSAGE_ *sm)
{
    if (!sbuf || !chan || !sm || !sm->RpcMsg) { raise_rpc(RPC_S_INVALID_ARG); return; }
    CStdStubBuffer_ *sb = (CStdStubBuffer_ *)sbuf;
    const CInterfaceStubHeader_ *h = &((const CInterfaceStubVtbl_ *)((const char *)sb->lpVtbl - offsetof(CInterfaceStubVtbl_, vtbl)))->header;
    sm->RpcMsg->BufferLength = sm->BufferLength;
    HRESULT hr = chan->GetBuffer(sm->RpcMsg, *h->piid);
    if (hr < 0) { raise_rpc((DWORD)hr); return; }
    sm->Buffer = sm->BufferStart = (uint8_t *)sm->RpcMsg->Buffer;
    sm->BufferEnd = sm->Buffer + sm->RpcMsg->BufferLength;
}

/* ================================================================== Server / Async NDR Calls */

static WINAPI LONG tt_rpc_ndr_sbuf_Call(void *sbuf, IRpcChannelBuffer_ *chan, RPC_MESSAGE_ *msg, DWORD *phase)
{
    if (phase) *phase = 0;
    DWORD st = stub_call(sbuf, chan, msg);
    if (st) raise_rpc(st);
    if (phase) *phase = 2;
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
static WINAPI void tt_NdrAsyncServerCall(RPC_MESSAGE_ *msg)
{
    tt_NdrServerCall(msg);
}

#if TT_64
static WINAPI LONG_PTR tt_NdrpClientCall2(const MIDL_STUB_DESC_ *desc, const uint8_t *f, void **stack_top, unsigned char fpu_args)
{
    (void)fpu_args;
    return (LONG_PTR)tt_ndr_client_entry(desc, desc ? desc->pFormatTypes : nullptr, f, (uint8_t *)stack_top, false);
}
static WINAPI uint64_t tt_NdrAsyncClientCall(const MIDL_STUB_DESC_ *desc, const uint8_t *f, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, f);
    uint8_t *frame = (uint8_t *)ap;
    /* First argument in async RPC is PRPC_ASYNC_STATE */
    RPC_ASYNC_STATE_ *as = frame ? *(RPC_ASYNC_STATE_ **)frame : nullptr;
    if (!as || as->Signature != RPC_ASYNC_SIG) {
        __builtin_ms_va_end(ap);
        raise_rpc(RPC_S_INVALID_ASYNC_HANDLE);
        return 0;
    }
    uint64_t r = tt_ndr_client_entry(desc, desc ? desc->pFormatTypes : nullptr, f, frame + 8, true);
    __builtin_ms_va_end(ap);
    /* Mark async call completed and signal event if configured */
    as->Lock = 0;
    as->Reserved[0] = (LONG_PTR)r;
    as->Reserved[1] = RPC_S_OK;
    if (as->NotificationType == 1 /* RpcNotificationTypeEvent */ && as->u.hEvent)
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(as->u.hEvent);
    return r;
}
static WINAPI uint64_t tt_Ndr64AsyncClientCall(const MIDL_STUBLESS_PROXY_INFO_ *info, ULONG n, void *ret, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, ret);
    uint8_t *frame = (uint8_t *)ap;
    const uint8_t *f = nullptr, *types = nullptr;
    uint64_t r = 0;
    if (!tt_ndr_proxy_format(info, n, &f, &types)) {
        __builtin_ms_va_end(ap);
        raise_rpc(RPC_S_CANNOT_SUPPORT);
        return 0;
    }
    RPC_ASYNC_STATE_ *as = frame ? *(RPC_ASYNC_STATE_ **)frame : nullptr;
    if (!as || as->Signature != RPC_ASYNC_SIG) {
        __builtin_ms_va_end(ap);
        raise_rpc(RPC_S_INVALID_ASYNC_HANDLE);
        return 0;
    }
    r = tt_ndr_client_entry(info->pStubDesc, types, f, frame + 8, true);
    __builtin_ms_va_end(ap);
    if (ret) memcpy(ret, &r, 8);
    as->Reserved[0] = (LONG_PTR)r;
    as->Reserved[1] = RPC_S_OK;
    if (as->NotificationType == 1 && as->u.hEvent)
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(as->u.hEvent);
    return r;
}
#else
static __attribute__((cdecl)) uint32_t tt_NdrAsyncClientCall(const MIDL_STUB_DESC_ *desc, const uint8_t *f, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, f);
    uint8_t *frame = __builtin_va_arg(ap, uint8_t *);
    __builtin_va_end(ap);
    RPC_ASYNC_STATE_ *as = frame ? *(RPC_ASYNC_STATE_ **)frame : nullptr;
    if (!as || as->Signature != RPC_ASYNC_SIG) {
        raise_rpc(RPC_S_INVALID_ASYNC_HANDLE);
        return 0;
    }
    uint32_t r = (uint32_t)tt_ndr_client_entry(desc, desc ? desc->pFormatTypes : nullptr, f, frame + 4, false);
    as->Reserved[0] = (LONG_PTR)r;
    as->Reserved[1] = RPC_S_OK;
    if (as->NotificationType == 1 && as->u.hEvent)
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(as->u.hEvent);
    return r;
}
#endif

/* ================================================================== TypeInfo Proxy/Stub */

namespace {
TT_GUID(IID_IPSF_, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
}

static WINAPI HRESULT tt_CreateProxyFromTypeInfo(ITypeInfo_ *ti, tt::IUnknown *outer, const GUID *riid, void **ppProxy, void **ppv)
{
    if (ppProxy) *ppProxy = nullptr;
    if (ppv) *ppv = nullptr;
    if (!ti || !riid || !ppProxy || !ppv) return E_INVALIDARG;
    TYPEATTR_ *attr = nullptr;
    HRESULT hr = ti->GetTypeAttr(&attr);
    if (hr < 0 || !attr) return hr < 0 ? hr : E_FAIL;
    GUID iid = attr->guid;
    ti->ReleaseTypeAttr(attr);
    if (!(iid == *riid)) return E_NOINTERFACE;
    /* Ask registered PSFactoryBuffer for this IID (or oleaut32 universal marshaler CLSID_PSOAInterface) */
    GUID clsid;
    hr = api<HRESULT (WINAPI *)(const GUID &, GUID *)>("ole32", "CoGetPSClsid")(*riid, &clsid);
    if (hr < 0) return hr;
    IPSFactoryBuf_ *psf = nullptr;
    hr = api<HRESULT (WINAPI *)(const GUID &, DWORD, void *, const GUID &, void **)>("ole32", "CoGetClassObject")(clsid, 1, nullptr, IID_IPSF_, (void **)&psf);
    if (hr < 0 || !psf) return hr < 0 ? hr : E_NOINTERFACE;
    hr = psf->CreateProxy(outer, *riid, ppProxy, ppv);
    psf->Release();
    return hr;
}

static WINAPI HRESULT tt_rpc_CreateServerFromTypeInfo(ITypeInfo_ *ti, const GUID *riid, tt::IUnknown *server, void **ppOut)
{
    if (ppOut) *ppOut = nullptr;
    if (!ti || !riid || !ppOut) return E_INVALIDARG;
    TYPEATTR_ *attr = nullptr;
    HRESULT hr = ti->GetTypeAttr(&attr);
    if (hr < 0 || !attr) return hr < 0 ? hr : E_FAIL;
    GUID iid = attr->guid;
    ti->ReleaseTypeAttr(attr);
    if (!(iid == *riid)) return E_NOINTERFACE;
    GUID clsid;
    hr = api<HRESULT (WINAPI *)(const GUID &, GUID *)>("ole32", "CoGetPSClsid")(*riid, &clsid);
    if (hr < 0) return hr;
    IPSFactoryBuf_ *psf = nullptr;
    hr = api<HRESULT (WINAPI *)(const GUID &, DWORD, void *, const GUID &, void **)>("ole32", "CoGetClassObject")(clsid, 1, nullptr, IID_IPSF_, (void **)&psf);
    if (hr < 0 || !psf) return hr < 0 ? hr : E_NOINTERFACE;
    hr = psf->CreateStub(*riid, server, ppOut);
    psf->Release();
    return hr;
}

TT_EXPORTS("rpcrt4", rpcrt4_ndr_ext,
    TT_X(NdrSimpleTypeMarshall), TT_X(NdrSimpleTypeUnmarshall),
    TT_X(NdrPointerMarshall), TT_X(NdrPointerUnmarshall), TT_X(NdrPointerBufferSize), TT_X(NdrPointerMemorySize), TT_X(NdrPointerFree),
    TT_X(NdrSimpleStructMarshall), TT_X(NdrSimpleStructUnmarshall), TT_X(NdrSimpleStructBufferSize), TT_X(NdrSimpleStructMemorySize), TT_X(NdrSimpleStructFree),
    TT_X(NdrConformantStructMarshall), TT_X(NdrConformantStructUnmarshall), TT_X(NdrConformantStructBufferSize), TT_X(NdrConformantStructMemorySize), TT_X(NdrConformantStructFree),
    TT_X(NdrConformantVaryingStructMarshall), TT_X(NdrConformantVaryingStructUnmarshall), TT_X(NdrConformantVaryingStructBufferSize), TT_X(NdrConformantVaryingStructMemorySize), TT_X(NdrConformantVaryingStructFree),
    TT_X(NdrComplexStructMarshall), TT_X(NdrComplexStructUnmarshall), TT_X(NdrComplexStructBufferSize), TT_X(NdrComplexStructMemorySize), TT_X(NdrComplexStructFree),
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
    TT_X(NdrServerCall), TT_X(NdrAsyncServerCall), TT_X(NdrAsyncClientCall),
#if TT_64
    TT_X(Ndr64AsyncClientCall), TT_X(NdrpClientCall2),
#endif
    TT_X(CreateProxyFromTypeInfo),
    { "CreateStubFromTypeInfo", (void *)tt_rpc_CreateServerFromTypeInfo })
