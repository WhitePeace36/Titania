/*
 * combase.dll Wave CB-1 (Topic 554): NDR proxy/stubless client & forwarding thunks,
 * MIDL proxy/stub extensions, Win64 HSTRING user marshaling, and 5 shared combase∩ole32
 * exports (registered in TT_EXPORTS("ole32", ...) so loader.cpp surfaces them on both
 * ole32.dll and combase.dll with zero duplicates).
 *
 * Exports (73 total: 68 in combase, 5 in ole32 -> both ole32 & combase):
 *  - ObjectStublessClient3..32 (30): stubless client proxy thunks -> tt_ndr_thunks[3..32]
 *  - NdrProxyForwardingFunction3..32 (30): delegating proxy thunks -> tt_ndr_fwd_thunks[3..32]
 *  - NdrExtStubInitialize, NdrOleDllGetClassObject, NdrOleInitializeExtension, NdrpFindInterface (4)
 *  - HSTRING_UserSize64, HSTRING_UserMarshal64, HSTRING_UserUnmarshal64, HSTRING_UserFree64 (4)
 *  - CoQueryAuthenticationServices, CoUnloadingWOW, EnableHookObject, GetHookInterface,
 *    UpdateDCOMSettings (5, registered in ole32 -> inherited by combase)
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/sysv_lock.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "winrt.h"
#include "com.h"
#include "ndr.h"
#include "util/com_publish.h"
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <new>

/* ================================================================== 60 NDR Proxy Thunks */
/*
 * src/ndr_call.cpp defines .globl tt_ndr_thunks (1024 x 16-byte slots -> tt_ndr_proxy_entry).
 * src/rpcproxy.cpp defines .globl tt_ndr_fwd_thunks (1024 x 16-byte slots -> tt_ndr_fwd_entry).
 *
 * Each exported symbol below is a pure .text tail-jump thunk into the matching 16-byte slot.
 * Because it performs no stack, flag, or register mutations, x64 ms_abi (including XMM0-3
 * float args and shadow space) and i386 stdcall (including callee stack cleanup via
 * tt_ndr_proxy_call32 / delegated target method) are preserved verbatim.
 */
extern "C" {
void tt_combase_osc3(void);  void tt_combase_osc4(void);  void tt_combase_osc5(void);
void tt_combase_osc6(void);  void tt_combase_osc7(void);  void tt_combase_osc8(void);
void tt_combase_osc9(void);  void tt_combase_osc10(void); void tt_combase_osc11(void);
void tt_combase_osc12(void); void tt_combase_osc13(void); void tt_combase_osc14(void);
void tt_combase_osc15(void); void tt_combase_osc16(void); void tt_combase_osc17(void);
void tt_combase_osc18(void); void tt_combase_osc19(void); void tt_combase_osc20(void);
void tt_combase_osc21(void); void tt_combase_osc22(void); void tt_combase_osc23(void);
void tt_combase_osc24(void); void tt_combase_osc25(void); void tt_combase_osc26(void);
void tt_combase_osc27(void); void tt_combase_osc28(void); void tt_combase_osc29(void);
void tt_combase_osc30(void); void tt_combase_osc31(void); void tt_combase_osc32(void);

void tt_combase_ndr_fwd3(void);  void tt_combase_ndr_fwd4(void);  void tt_combase_ndr_fwd5(void);
void tt_combase_ndr_fwd6(void);  void tt_combase_ndr_fwd7(void);  void tt_combase_ndr_fwd8(void);
void tt_combase_ndr_fwd9(void);  void tt_combase_ndr_fwd10(void); void tt_combase_ndr_fwd11(void);
void tt_combase_ndr_fwd12(void); void tt_combase_ndr_fwd13(void); void tt_combase_ndr_fwd14(void);
void tt_combase_ndr_fwd15(void); void tt_combase_ndr_fwd16(void); void tt_combase_ndr_fwd17(void);
void tt_combase_ndr_fwd18(void); void tt_combase_ndr_fwd19(void); void tt_combase_ndr_fwd20(void);
void tt_combase_ndr_fwd21(void); void tt_combase_ndr_fwd22(void); void tt_combase_ndr_fwd23(void);
void tt_combase_ndr_fwd24(void); void tt_combase_ndr_fwd25(void); void tt_combase_ndr_fwd26(void);
void tt_combase_ndr_fwd27(void); void tt_combase_ndr_fwd28(void); void tt_combase_ndr_fwd29(void);
void tt_combase_ndr_fwd30(void); void tt_combase_ndr_fwd31(void); void tt_combase_ndr_fwd32(void);
}

#define TT_CB_OSC_ASM(n) \
    ".p2align 4\n.globl tt_combase_osc" #n "\n.type tt_combase_osc" #n ", @function\n" \
    "tt_combase_osc" #n ":\n\tjmp tt_ndr_thunks + 16*" #n "\n" \
    ".size tt_combase_osc" #n ", . - tt_combase_osc" #n "\n"

#define TT_CB_FWD_ASM(n) \
    ".p2align 4\n.globl tt_combase_ndr_fwd" #n "\n.type tt_combase_ndr_fwd" #n ", @function\n" \
    "tt_combase_ndr_fwd" #n ":\n\tjmp tt_ndr_fwd_thunks + 16*" #n "\n" \
    ".size tt_combase_ndr_fwd" #n ", . - tt_combase_ndr_fwd" #n "\n"

asm(".text\n"
    TT_CB_OSC_ASM(3)  TT_CB_OSC_ASM(4)  TT_CB_OSC_ASM(5)  TT_CB_OSC_ASM(6)  TT_CB_OSC_ASM(7)
    TT_CB_OSC_ASM(8)  TT_CB_OSC_ASM(9)  TT_CB_OSC_ASM(10) TT_CB_OSC_ASM(11) TT_CB_OSC_ASM(12)
    TT_CB_OSC_ASM(13) TT_CB_OSC_ASM(14) TT_CB_OSC_ASM(15) TT_CB_OSC_ASM(16) TT_CB_OSC_ASM(17)
    TT_CB_OSC_ASM(18) TT_CB_OSC_ASM(19) TT_CB_OSC_ASM(20) TT_CB_OSC_ASM(21) TT_CB_OSC_ASM(22)
    TT_CB_OSC_ASM(23) TT_CB_OSC_ASM(24) TT_CB_OSC_ASM(25) TT_CB_OSC_ASM(26) TT_CB_OSC_ASM(27)
    TT_CB_OSC_ASM(28) TT_CB_OSC_ASM(29) TT_CB_OSC_ASM(30) TT_CB_OSC_ASM(31) TT_CB_OSC_ASM(32)
    TT_CB_FWD_ASM(3)  TT_CB_FWD_ASM(4)  TT_CB_FWD_ASM(5)  TT_CB_FWD_ASM(6)  TT_CB_FWD_ASM(7)
    TT_CB_FWD_ASM(8)  TT_CB_FWD_ASM(9)  TT_CB_FWD_ASM(10) TT_CB_FWD_ASM(11) TT_CB_FWD_ASM(12)
    TT_CB_FWD_ASM(13) TT_CB_FWD_ASM(14) TT_CB_FWD_ASM(15) TT_CB_FWD_ASM(16) TT_CB_FWD_ASM(17)
    TT_CB_FWD_ASM(18) TT_CB_FWD_ASM(19) TT_CB_FWD_ASM(20) TT_CB_FWD_ASM(21) TT_CB_FWD_ASM(22)
    TT_CB_FWD_ASM(23) TT_CB_FWD_ASM(24) TT_CB_FWD_ASM(25) TT_CB_FWD_ASM(26) TT_CB_FWD_ASM(27)
    TT_CB_FWD_ASM(28) TT_CB_FWD_ASM(29) TT_CB_FWD_ASM(30) TT_CB_FWD_ASM(31) TT_CB_FWD_ASM(32));

#undef TT_CB_OSC_ASM
#undef TT_CB_FWD_ASM

namespace {

#define CB_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

constexpr DWORD WDT_INPROC_CALL_   = 0x48746457u;
constexpr DWORD WDT_INPROC64_CALL_ = 0x50746457u;
constexpr DWORD MSHCTX_INPROC_     = 3u;
constexpr DWORD USER_MARSHAL_SIG_  = 0x55535243u; /* 'USRC' */
constexpr DWORD HSTRING_MAX_CHARS_ = 0x7FFFFFF0u / sizeof(WCHAR); /* Win11 HSTRING length limit */

/* Matches src/session.cpp's hstr header layout (HSTRING_HEADER is flags..buf: 24B x64 / 20B i386) */
struct hstr_hdr_ {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
};
static_assert(offsetof(hstr_hdr_, buf) == 16 && sizeof(hstr_hdr_) == (TT_64 ? 24 : 20), "HSTRING header layout");

/* Minimal MIDL proxy/stub layouts matching rpcproxy.h & src/rpcproxy.cpp */
struct CInterfaceSbufHeader_ {
    const GUID *piid;
    const void *pServerInfo;
    ULONG DispatchTableCount;
    const void *const *pDispatchTable;
};
struct CInterfaceSbufVtbl_ {
    CInterfaceSbufHeader_ header;
    void *Vtbl[10];
};
typedef int (WINAPI *iid_lookup_fn_)(const GUID *, int *);
struct ProxyFileInfo_ {
    void *const *pProxyVtblList;
    CInterfaceSbufVtbl_ *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    iid_lookup_fn_ pIIDLookupRtn;
    USHORT TableSize;
    USHORT TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
};
struct CStdPSFactoryBuf_ {
    const void *lpVtbl;
    LONG RefCount;
    const ProxyFileInfo_ **pProxyFileList;
    LONG Filler1;
};

struct SOLE_AUTHENTICATION_SERVICE_ {
    DWORD dwAuthnSvc;
    DWORD dwAuthzSvc;
    WCHAR *pPrincipalName;
    HRESULT hr;
};
static_assert(sizeof(SOLE_AUTHENTICATION_SERVICE_) == (TT_64 ? 24 : 16), "SOLE_AUTHENTICATION_SERVICE layout");

void raise_rpc(DWORD st)
{
    CB_API("kernel32", "RaiseException", void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))(st, 0, 0, nullptr);
}

inline ULONG align_len_checked(ULONG n, ULONG mask, DWORD *err)
{
    if (*err) return n;
    if (n > 0xFFFFFFFFu - mask) { *err = ndr::RPC_S_INVALID_BOUND; return n; }
    return (n + mask) & ~mask;
}

inline ULONG add_len_checked(ULONG n, uint64_t add, DWORD *err)
{
    if (*err) return n;
    if (add > 0xFFFFFFFFull - (uint64_t)n) { *err = ndr::RPC_S_INVALID_BOUND; return n; }
    return n + (ULONG)add;
}

inline bool probe_flags_ctx(const ULONG *flags, DWORD *ctx_out)
{
    *ctx_out = 0;
    if (!flags) return true;
    NTSTATUS st = 0;
    ULONG v = 0;
    if (!tt_probe_read_val(flags, &v, &st)) return false;
    *ctx_out = v & 0xFFFFu;
    return true;
}

inline bool probe_hstring_valid(HSTRING h, bool need_ref_write)
{
    if (!h) return true;
    NTSTATUS st = 0;
    hstr_hdr_ hdr;
    if (!tt_probe_read_val((const hstr_hdr_ *)h, &hdr, &st)) return false;
    if (hdr.len > HSTRING_MAX_CHARS_) return false;
    if (hdr.len && !tt_probe_read_range(hdr.buf, (size_t)hdr.len * sizeof(WCHAR), &st)) return false;
    if (need_ref_write && !(hdr.flags & 1u)) {
        /* Heap HSTRING: WindowsDuplicateString/WindowsDeleteString atomically mutate refs right after hstr_hdr_ */
        if (!tt_probe_write_range((char *)h + sizeof(hstr_hdr_), sizeof(int), &st)) return false;
    }
    return true;
}

/* Cached guest-heap NDR/OLE extension tables for NdrOleInitializeExtension (zero host ELF leaks) */
struct NdrOleExtTables {
    void **ext_table;
    void **fwd_table;
};
pthread_mutex_t g_ndr_ext_lock = PTHREAD_MUTEX_INITIALIZER;
NdrOleExtTables g_ndr_ext_tables = { nullptr, nullptr };

/* Cached DCOM registry settings updated by UpdateDCOMSettings */
struct DcomSettings {
    BOOL enable_dcom;
    DWORD legacy_authn_level;
    DWORD legacy_imp_level;
    LONG refresh_count;
};
pthread_mutex_t g_dcom_lock = PTHREAD_MUTEX_INITIALIZER;
DcomSettings g_dcom_settings = { TRUE, 2 /* RPC_C_AUTHN_LEVEL_CONNECT */, 2 /* RPC_C_IMP_LEVEL_IDENTIFY */, 0 };

volatile LONG g_wow_loaded = 0;

void *resolve_pe_export(HMODULE mod, const char *name)
{
    if (!mod || !name) return nullptr;
    return (void *)CB_API("kernel32", "GetProcAddress", FARPROC (WINAPI *)(HMODULE, const char *))(mod, name);
}

bool ensure_ndr_ext_tables(void ***out_ext, void ***out_fwd)
{
    void **ext = __atomic_load_n(&g_ndr_ext_tables.ext_table, __ATOMIC_ACQUIRE);
    void **fwd = __atomic_load_n(&g_ndr_ext_tables.fwd_table, __ATOMIC_ACQUIRE);
    if (ext && fwd) {
        *out_ext = ext;
        *out_fwd = fwd;
        return true;
    }

    /* Resolve DLL exports and allocate guest-heap tables OUTSIDE g_ndr_ext_lock (never hold lock across LoadLibraryW) */
    typedef HMODULE (WINAPI *loadlib_t)(const WCHAR *);
    loadlib_t load_lib = CB_API("kernel32", "LoadLibraryW", loadlib_t);
    HMODULE h_rpc = load_lib ? load_lib((const WCHAR *)u"rpcrt4.dll") : nullptr;
    HMODULE h_cb  = load_lib ? load_lib((const WCHAR *)u"combase.dll") : nullptr;

    static const char *const k_ext_names[] = {
        "NdrDllGetClassObject",
        "NdrDllCanUnloadNow",
        "NdrDllRegisterProxy",
        "NdrDllUnregisterProxy",
        "NdrCStdStubBuffer_Release",
        "NdrCStdStubBuffer2_Release",
        "CStdStubBuffer_QueryInterface",
        "CStdStubBuffer_AddRef",
        "CStdStubBuffer_Connect",
        "CStdStubBuffer_Disconnect",
        "CStdStubBuffer_Invoke",
        "CStdStubBuffer_IsIIDSupported",
        "CStdStubBuffer_CountRefs",
        "CStdStubBuffer_DebugServerQueryInterface",
        "CStdStubBuffer_DebugServerRelease",
        "IUnknown_QueryInterface_Proxy",
        "IUnknown_AddRef_Proxy",
        "IUnknown_Release_Proxy",
        "NdrProxyInitialize",
        "NdrProxyGetBuffer",
        "NdrProxySendReceive",
        "NdrProxyFreeBuffer",
        "NdrProxyErrorHandler",
        "NdrStubInitialize",
        "NdrStubGetBuffer",
        "NdrStubForwardingFunction",
        "NdrOleAllocate",
        "NdrOleFree",
    };
    constexpr size_t k_ext_count = sizeof(k_ext_names) / sizeof(k_ext_names[0]);
    /* 30 ObjectStublessClient3..32 + 30 NdrProxyForwardingFunction3..32 + 3 combase NDR helpers */
    constexpr size_t k_fwd_count = 63;

    void **new_ext = (void **)tt_heap_alloc(k_ext_count * sizeof(void *), true);
    void **new_fwd = (void **)tt_heap_alloc(k_fwd_count * sizeof(void *), true);
    if (!new_ext || !new_fwd) {
        if (new_ext) tt_heap_free(new_ext);
        if (new_fwd) tt_heap_free(new_fwd);
        return false;
    }
    for (size_t i = 0; i < k_ext_count; i++)
        new_ext[i] = resolve_pe_export(h_rpc, k_ext_names[i]);

    char namebuf[40];
    size_t idx = 0;
    for (unsigned n = 3; n <= 32; n++) {
        snprintf(namebuf, sizeof namebuf, "ObjectStublessClient%u", n);
        new_fwd[idx++] = resolve_pe_export(h_cb, namebuf);
    }
    for (unsigned n = 3; n <= 32; n++) {
        snprintf(namebuf, sizeof namebuf, "NdrProxyForwardingFunction%u", n);
        new_fwd[idx++] = resolve_pe_export(h_cb, namebuf);
    }
    new_fwd[idx++] = resolve_pe_export(h_cb, "NdrOleDllGetClassObject");
    new_fwd[idx++] = resolve_pe_export(h_cb, "NdrExtStubInitialize");
    new_fwd[idx++] = resolve_pe_export(h_cb, "NdrpFindInterface");

    {
        tt::SysvScopedLock l(g_ndr_ext_lock);
        ext = g_ndr_ext_tables.ext_table;
        fwd = g_ndr_ext_tables.fwd_table;
        if (!ext || !fwd) {
            __atomic_store_n(&g_ndr_ext_tables.fwd_table, new_fwd, __ATOMIC_RELEASE);
            __atomic_store_n(&g_ndr_ext_tables.ext_table, new_ext, __ATOMIC_RELEASE);
            ext = new_ext;
            fwd = new_fwd;
            new_ext = nullptr;
            new_fwd = nullptr;
        }
    }

    if (new_ext) tt_heap_free(new_ext);
    if (new_fwd) tt_heap_free(new_fwd);
    *out_ext = ext;
    *out_fwd = fwd;
    return true;
}

} // namespace

/* ================================================================== 4 MIDL Proxy/Stub Extensions */

static WINAPI void tt_combase_ndr_ext_sbuf_init(RPC_MESSAGE_ *msg, MIDL_STUB_MESSAGE_ *sm,
                                                const MIDL_STUB_DESC_ *desc, IRpcChannelBuffer_ *chan)
{
    NTSTATUS st = 0;
    if (!msg || !sm || !desc ||
        !tt_probe_read_range(msg, sizeof(RPC_MESSAGE_), &st) ||
        !tt_probe_write_range(sm, sizeof(MIDL_STUB_MESSAGE_), &st) ||
        !tt_probe_read_range(desc, sizeof(MIDL_STUB_DESC_), &st)) {
        raise_rpc(ndr::RPC_S_INVALID_ARG);
        return;
    }
    if (chan) {
        void *vtbl = nullptr;
        if (!tt_probe_read_val((void *const *)chan, &vtbl, &st) || !vtbl ||
            !tt_probe_read_range(vtbl, 8 * sizeof(void *), &st)) {
            raise_rpc(ndr::RPC_S_INVALID_ARG);
            return;
        }
    }
    typedef void (WINAPI *init_fn_t)(RPC_MESSAGE_ *, MIDL_STUB_MESSAGE_ *, const MIDL_STUB_DESC_ *, IRpcChannelBuffer_ *);
    init_fn_t fn = CB_API("rpcrt4", "NdrStubInitialize", init_fn_t);
    if (!fn) {
        raise_rpc(ndr::RPC_S_INTERNAL_ERROR);
        return;
    }
    fn(msg, sm, desc, chan);
    (void)tt::com_poke_u32_ms(&sm->dwStubPhase, 0); /* STUB_UNMARSHAL */
}

static WINAPI TT_NOSP HRESULT tt_combase_ndr_ole_dll_gco(const GUID *rclsid, const GUID *riid, void **ppv,
                                                         const ProxyFileInfo_ **list, const GUID *dll_clsid,
                                                         CStdPSFactoryBuf_ *factory)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st) || !tt::com_clear(ppv)) return E_POINTER;
    GUID clsid_snap{}, iid_snap{}, dll_clsid_snap{};
    if (!rclsid || !riid || !list || !factory ||
        !tt_probe_read_range(rclsid, sizeof(GUID), &st) || !tt_probe_read_guid(rclsid, &clsid_snap) ||
        !tt_probe_read_range(riid, sizeof(GUID), &st) || !tt_probe_read_guid(riid, &iid_snap) ||
        !tt_probe_read_range(list, sizeof(void *), &st) ||
        !tt_probe_write_range(factory, sizeof(CStdPSFactoryBuf_), &st)) {
        return E_INVALIDARG;
    }
    if (dll_clsid && (!tt_probe_read_range(dll_clsid, sizeof(GUID), &st) || !tt_probe_read_guid(dll_clsid, &dll_clsid_snap)))
        return E_INVALIDARG;

    typedef HRESULT (WINAPI *gco_fn_t)(const GUID *, const GUID *, void **, const ProxyFileInfo_ **,
                                       const GUID *, CStdPSFactoryBuf_ *);
    gco_fn_t fn = CB_API("rpcrt4", "NdrDllGetClassObject", gco_fn_t);
    if (!fn) return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
    void *tmp = nullptr;
    HRESULT hr = fn(&clsid_snap, &iid_snap, &tmp, list, dll_clsid ? &dll_clsid_snap : nullptr, factory);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(ppv, tmp);
}

static WINAPI HRESULT tt_combase_ndr_ole_init_ext(const void **ppExt, const void **ppFwd)
{
    NTSTATUS st = 0;
    if (!ppExt && !ppFwd) return E_INVALIDARG;
    if (ppExt && !tt_probe_write_range((void *)ppExt, sizeof(void *), &st)) return E_POINTER;
    if (ppFwd && !tt_probe_write_range((void *)ppFwd, sizeof(void *), &st)) return E_POINTER;
    if (ppExt && !tt::com_clear(const_cast<void **>(ppExt))) return E_POINTER;
    if (ppFwd && !tt::com_clear(const_cast<void **>(ppFwd))) return E_POINTER;

    void **ext = nullptr, **fwd = nullptr;
    if (!ensure_ndr_ext_tables(&ext, &fwd)) return E_OUTOFMEMORY;
    if (ppExt && !tt::com_poke_ptr_ms(const_cast<void **>(ppExt), ext)) return E_POINTER;
    if (ppFwd && !tt::com_poke_ptr_ms(const_cast<void **>(ppFwd), fwd)) {
        if (ppExt) (void)tt::com_clear(const_cast<void **>(ppExt));
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI BOOL tt_combase_ndr_find_iface(const ProxyFileInfo_ **list, const GUID *riid,
                                             const ProxyFileInfo_ **ppInfo, LONG *pIndex)
{
    NTSTATUS st = 0;
    if (ppInfo && !tt_probe_write_range((void *)ppInfo, sizeof(void *), &st)) return FALSE;
    if (pIndex && !tt_probe_write_range(pIndex, sizeof(LONG), &st)) return FALSE;
    if (ppInfo && !tt::com_clear(const_cast<void **>(reinterpret_cast<const void **>(ppInfo)))) return FALSE;
    if (pIndex && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pIndex), 0)) return FALSE;
    GUID target_iid;
    if (!list || !riid || !tt_probe_read_val(riid, &target_iid, &st)) return FALSE;

    for (size_t fi = 0; ; fi++) {
        size_t off = 0;
        uintptr_t entry = 0;
        if (!tt::checked_mul(fi, sizeof(*list), &off) || !tt::checked_add((uintptr_t)list, off, &entry)) break;
        const ProxyFileInfo_ *f = nullptr;
        if (!tt_probe_read_val((const ProxyFileInfo_ *const *)entry, &f, &st) || !f) break;
        ProxyFileInfo_ info;
        if (!tt_probe_read_val(f, &info, &st)) return FALSE;
        if (info.pIIDLookupRtn) {
            if (!tt_code_callable((const void *)info.pIIDLookupRtn)) return FALSE;
            int idx = 0;
            int hit = 0;
            { tt::AppCall app; hit = info.pIIDLookupRtn(riid, &idx); }
            if (hit) {
                LONG lidx = (LONG)idx;
                if (ppInfo && !tt::com_poke_ptr_ms(const_cast<void **>(reinterpret_cast<const void **>(ppInfo)),
                                                   const_cast<ProxyFileInfo_ *>(f)))
                    return FALSE;
                if (pIndex && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pIndex), (uint32_t)lidx)) {
                    if (ppInfo) (void)tt::com_clear(const_cast<void **>(reinterpret_cast<const void **>(ppInfo)));
                    return FALSE;
                }
                return TRUE;
            }
            continue;
        }
        if (!info.pStubVtblList || !info.TableSize) continue;
        if ((size_t)info.TableSize > (~(size_t)0) / sizeof(void *)) return FALSE;
        if (!tt_probe_read_range(info.pStubVtblList, (size_t)info.TableSize * sizeof(void *), &st)) return FALSE;
        for (USHORT i = 0; i < info.TableSize; i++) {
            CInterfaceSbufVtbl_ *sv = nullptr;
            if (!tt_probe_read_val(&info.pStubVtblList[i], &sv, &st) || !sv) continue;
            CInterfaceSbufHeader_ hdr;
            if (!tt_probe_read_val(&sv->header, &hdr, &st) || !hdr.piid) continue;
            GUID cand;
            if (!tt_probe_read_val(hdr.piid, &cand, &st)) continue;
            if (cand == target_iid) {
                LONG li = (LONG)i;
                if (ppInfo && !tt::com_poke_ptr_ms(const_cast<void **>(reinterpret_cast<const void **>(ppInfo)),
                                                   const_cast<ProxyFileInfo_ *>(f)))
                    return FALSE;
                if (pIndex && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pIndex), (uint32_t)li)) {
                    if (ppInfo) (void)tt::com_clear(const_cast<void **>(reinterpret_cast<const void **>(ppInfo)));
                    return FALSE;
                }
                return TRUE;
            }
        }
    }
    return FALSE;
}

/* ================================================================== 4 HSTRING_User*64 */

/* combase_ext.cpp: the one implementation of the HSTRING wire form; wide = the 8-byte handle of these entry points
 * (on x64 the plain form). Here: the probes of flags and ph. */
WINAPI ULONG tt_hstring_user_size(ULONG *flags, ULONG start, HSTRING *ph, bool wide);
WINAPI unsigned char *tt_hstring_user_marshal(ULONG *flags, unsigned char *buf, HSTRING *ph, bool wide);
WINAPI unsigned char *tt_hstring_user_unmarshal(ULONG *flags, unsigned char *buf, HSTRING *ph, bool wide);

static WINAPI ULONG tt_HSTRING_UserSize64(ULONG *flags, ULONG start, HSTRING *ph)
{
    DWORD ctx = 0;
    if (!probe_flags_ctx(flags, &ctx)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return start;
    }
    HSTRING h = nullptr;
    if (ph) {
        NTSTATUS st = 0;
        if (!tt_probe_read_val(ph, &h, &st)) {
            raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
            return start;
        }
        if (!probe_hstring_valid(h, false)) {
            raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
            return start;
        }
    }
    (void)ctx;
    return tt_hstring_user_size(flags, start, ph, true);   /* the one implementation (combase_ext.cpp): the form Windows writes */
}

static WINAPI unsigned char *tt_HSTRING_UserMarshal64(ULONG *flags, unsigned char *buf, HSTRING *ph)
{
    DWORD ctx = 0;
    if (!probe_flags_ctx(flags, &ctx)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return buf;
    }
    if (!buf) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return nullptr;
    }
    HSTRING h = nullptr;
    if (ph) {
        NTSTATUS st = 0;
        if (!tt_probe_read_val(ph, &h, &st)) {
            raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
            return buf;
        }
        if (!probe_hstring_valid(h, ctx == MSHCTX_INPROC_)) {
            raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
            return buf;
        }
    }
    return tt_hstring_user_marshal(flags, buf, ph, true);
}

static WINAPI unsigned char *tt_HSTRING_UserUnmarshal64(ULONG *flags, unsigned char *buf, HSTRING *ph)
{
    DWORD ctx = 0;
    if (!probe_flags_ctx(flags, &ctx)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return buf;
    }
    if (!buf) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return nullptr;
    }
    if (ph) {
        NTSTATUS st = 0;
        if (!tt_probe_write_range(ph, sizeof(HSTRING), &st)) {
            raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
            return buf;
        }
    }
    (void)ctx;
    return tt_hstring_user_unmarshal(flags, buf, ph, true);   /* by the context, the tag is not validated (as Windows) */
}

static WINAPI void tt_HSTRING_UserFree64(ULONG *flags, HSTRING *ph)
{
    DWORD ctx = 0;
    if (!probe_flags_ctx(flags, &ctx)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return;
    }
    (void)ctx;
    if (!ph) return;
    NTSTATUS st = 0;
    HSTRING h = nullptr;
    if (!tt_probe_write_range(ph, sizeof(HSTRING), &st) || !tt_peek_copy(&h, ph, sizeof h)) return;
    if (h) {
        if (!tt::com_clear(ph)) return;
        if (probe_hstring_valid(h, true))
            CB_API("combase", "WindowsDeleteString", HRESULT (WINAPI *)(HSTRING))(h);
    }
}

/* ================================================================== 5 Shared combase ∩ ole32 */

static WINAPI TT_NOSP HRESULT tt_CoQueryAuthenticationServices(DWORD *pcAuthSvc, SOLE_AUTHENTICATION_SERVICE_ **asAuthSvc)
{
    NTSTATUS st = 0;
    if (!pcAuthSvc || !asAuthSvc ||
        !tt_probe_write_range(pcAuthSvc, sizeof(DWORD), &st) ||
        !tt_probe_write_range(asAuthSvc, sizeof(void *), &st)) {
        return E_INVALIDARG;
    }
    DWORD zcnt = 0;
    SOLE_AUTHENTICATION_SERVICE_ *zptr = nullptr;
    if (!tt_poke_copy(pcAuthSvc, &zcnt, sizeof zcnt) || !tt_poke_copy(asAuthSvc, &zptr, sizeof zptr))
        return E_INVALIDARG;

    constexpr DWORD k_count = 2;
    SOLE_AUTHENTICATION_SERVICE_ *arr = (SOLE_AUTHENTICATION_SERVICE_ *)tt_CoTaskMemAlloc(k_count * sizeof(*arr));
    if (!arr) return E_OUTOFMEMORY;
    memset(arr, 0, k_count * sizeof(*arr));

    /* Standard Windows COM authentication services (NTLM + Negotiate, matching QueryBlanket in src/misc.cpp) */
    arr[0].dwAuthnSvc     = 10; /* RPC_C_AUTHN_WINNT */
    arr[0].dwAuthzSvc     = 0;  /* RPC_C_AUTHZ_NONE */
    arr[0].pPrincipalName = nullptr;
    arr[0].hr             = S_OK;

    arr[1].dwAuthnSvc     = 9;  /* RPC_C_AUTHN_GSS_NEGOTIATE */
    arr[1].dwAuthzSvc     = 0;  /* RPC_C_AUTHZ_NONE */
    arr[1].pPrincipalName = nullptr;
    arr[1].hr             = S_OK;

    DWORD cnt = k_count;
    if (!tt_poke_copy(pcAuthSvc, &cnt, sizeof cnt)) {
        tt_CoTaskMemFree(arr);
        return E_INVALIDARG;
    }
    if (!tt_poke_copy(asAuthSvc, &arr, sizeof arr)) {
        (void)tt_poke_copy(pcAuthSvc, &zcnt, sizeof zcnt);
        tt_CoTaskMemFree(arr);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_CoUnloadingWOW(BOOL fLoad)
{
    __atomic_store_n(&g_wow_loaded, fLoad ? 1 : 0, __ATOMIC_RELEASE);
    if (!fLoad) {
        typedef void (WINAPI *free_unused_t)(DWORD, DWORD);
        free_unused_t fn = CB_API("ole32", "CoFreeUnusedLibrariesEx", free_unused_t);
        if (fn) fn(0, 0);
    }
    return S_OK;
}

static WINAPI HRESULT tt_EnableHookObject(BOOL bEnable, BOOL *pfEnable)
{
    (void)bEnable;
    NTSTATUS st = 0;
    if (pfEnable && !tt_probe_write_range(pfEnable, sizeof(BOOL), &st)) return E_POINTER;
    /* Win11 26100: legacy HookOle is not enabled in standard COM processes -> E_UNEXPECTED */
    return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
}

static WINAPI HRESULT tt_GetHookInterface(void **ppHook)
{
    NTSTATUS st = 0;
    if (!ppHook || !tt_probe_write_range(ppHook, sizeof(void *), &st) || !tt_poke_zero(ppHook, sizeof(void *))) return E_POINTER;
    return E_NOINTERFACE;
}

static WINAPI HRESULT tt_UpdateDCOMSettings(void)
{
    typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *reg_close_t)(HANDLE);

    reg_open_t  reg_open  = CB_API("advapi32", "RegOpenKeyExW", reg_open_t);
    reg_query_t reg_query = CB_API("advapi32", "RegQueryValueExW", reg_query_t);
    reg_close_t reg_close = CB_API("advapi32", "RegCloseKey", reg_close_t);

    BOOL enable_dcom = TRUE;
    DWORD authn_level = 2; /* RPC_C_AUTHN_LEVEL_CONNECT */
    DWORD imp_level = 2;   /* RPC_C_IMP_LEVEL_IDENTIFY */

    if (reg_open && reg_query && reg_close) {
        static const HANDLE HKLM = (HANDLE)(LONG_PTR)(LONG)0x80000002;
        HANDLE key = nullptr;
        if (reg_open(HKLM, (const WCHAR *)u"Software\\Microsoft\\Ole", 0, 0x20019 /* KEY_READ */, &key) == 0 && key) {
            WCHAR yn[8] = {};
            DWORD type = 0, cb = sizeof(yn);
            if (reg_query(key, (const WCHAR *)u"EnableDCOM", nullptr, &type, (BYTE *)yn, &cb) == 0 &&
                type == 1 /* REG_SZ */ && cb >= sizeof(WCHAR)) {
                enable_dcom = (yn[0] == u'Y' || yn[0] == u'y') ? TRUE : FALSE;
            }
            DWORD val = 0;
            cb = sizeof(val);
            if (reg_query(key, (const WCHAR *)u"LegacyAuthenticationLevel", nullptr, &type, (BYTE *)&val, &cb) == 0 &&
                type == 4 /* REG_DWORD */ && cb == sizeof(val)) {
                authn_level = val;
            }
            cb = sizeof(val);
            if (reg_query(key, (const WCHAR *)u"LegacyImpersonationLevel", nullptr, &type, (BYTE *)&val, &cb) == 0 &&
                type == 4 /* REG_DWORD */ && cb == sizeof(val)) {
                imp_level = val;
            }
            reg_close(key);
        }
    }

    {
        tt::SysvScopedLock l(g_dcom_lock);
        g_dcom_settings.enable_dcom        = enable_dcom;
        g_dcom_settings.legacy_authn_level = authn_level;
        g_dcom_settings.legacy_imp_level   = imp_level;
        g_dcom_settings.refresh_count++;
    }
    return S_OK;
}

/* ================================================================== Export Registration */

TT_EXPORTS("combase", combase_proxy_ext,
    { "ObjectStublessClient3",  (void *)tt_combase_osc3  },
    { "ObjectStublessClient4",  (void *)tt_combase_osc4  },
    { "ObjectStublessClient5",  (void *)tt_combase_osc5  },
    { "ObjectStublessClient6",  (void *)tt_combase_osc6  },
    { "ObjectStublessClient7",  (void *)tt_combase_osc7  },
    { "ObjectStublessClient8",  (void *)tt_combase_osc8  },
    { "ObjectStublessClient9",  (void *)tt_combase_osc9  },
    { "ObjectStublessClient10", (void *)tt_combase_osc10 },
    { "ObjectStublessClient11", (void *)tt_combase_osc11 },
    { "ObjectStublessClient12", (void *)tt_combase_osc12 },
    { "ObjectStublessClient13", (void *)tt_combase_osc13 },
    { "ObjectStublessClient14", (void *)tt_combase_osc14 },
    { "ObjectStublessClient15", (void *)tt_combase_osc15 },
    { "ObjectStublessClient16", (void *)tt_combase_osc16 },
    { "ObjectStublessClient17", (void *)tt_combase_osc17 },
    { "ObjectStublessClient18", (void *)tt_combase_osc18 },
    { "ObjectStublessClient19", (void *)tt_combase_osc19 },
    { "ObjectStublessClient20", (void *)tt_combase_osc20 },
    { "ObjectStublessClient21", (void *)tt_combase_osc21 },
    { "ObjectStublessClient22", (void *)tt_combase_osc22 },
    { "ObjectStublessClient23", (void *)tt_combase_osc23 },
    { "ObjectStublessClient24", (void *)tt_combase_osc24 },
    { "ObjectStublessClient25", (void *)tt_combase_osc25 },
    { "ObjectStublessClient26", (void *)tt_combase_osc26 },
    { "ObjectStublessClient27", (void *)tt_combase_osc27 },
    { "ObjectStublessClient28", (void *)tt_combase_osc28 },
    { "ObjectStublessClient29", (void *)tt_combase_osc29 },
    { "ObjectStublessClient30", (void *)tt_combase_osc30 },
    { "ObjectStublessClient31", (void *)tt_combase_osc31 },
    { "ObjectStublessClient32", (void *)tt_combase_osc32 },
    { "NdrProxyForwardingFunction3",  (void *)tt_combase_ndr_fwd3  },
    { "NdrProxyForwardingFunction4",  (void *)tt_combase_ndr_fwd4  },
    { "NdrProxyForwardingFunction5",  (void *)tt_combase_ndr_fwd5  },
    { "NdrProxyForwardingFunction6",  (void *)tt_combase_ndr_fwd6  },
    { "NdrProxyForwardingFunction7",  (void *)tt_combase_ndr_fwd7  },
    { "NdrProxyForwardingFunction8",  (void *)tt_combase_ndr_fwd8  },
    { "NdrProxyForwardingFunction9",  (void *)tt_combase_ndr_fwd9  },
    { "NdrProxyForwardingFunction10", (void *)tt_combase_ndr_fwd10 },
    { "NdrProxyForwardingFunction11", (void *)tt_combase_ndr_fwd11 },
    { "NdrProxyForwardingFunction12", (void *)tt_combase_ndr_fwd12 },
    { "NdrProxyForwardingFunction13", (void *)tt_combase_ndr_fwd13 },
    { "NdrProxyForwardingFunction14", (void *)tt_combase_ndr_fwd14 },
    { "NdrProxyForwardingFunction15", (void *)tt_combase_ndr_fwd15 },
    { "NdrProxyForwardingFunction16", (void *)tt_combase_ndr_fwd16 },
    { "NdrProxyForwardingFunction17", (void *)tt_combase_ndr_fwd17 },
    { "NdrProxyForwardingFunction18", (void *)tt_combase_ndr_fwd18 },
    { "NdrProxyForwardingFunction19", (void *)tt_combase_ndr_fwd19 },
    { "NdrProxyForwardingFunction20", (void *)tt_combase_ndr_fwd20 },
    { "NdrProxyForwardingFunction21", (void *)tt_combase_ndr_fwd21 },
    { "NdrProxyForwardingFunction22", (void *)tt_combase_ndr_fwd22 },
    { "NdrProxyForwardingFunction23", (void *)tt_combase_ndr_fwd23 },
    { "NdrProxyForwardingFunction24", (void *)tt_combase_ndr_fwd24 },
    { "NdrProxyForwardingFunction25", (void *)tt_combase_ndr_fwd25 },
    { "NdrProxyForwardingFunction26", (void *)tt_combase_ndr_fwd26 },
    { "NdrProxyForwardingFunction27", (void *)tt_combase_ndr_fwd27 },
    { "NdrProxyForwardingFunction28", (void *)tt_combase_ndr_fwd28 },
    { "NdrProxyForwardingFunction29", (void *)tt_combase_ndr_fwd29 },
    { "NdrProxyForwardingFunction30", (void *)tt_combase_ndr_fwd30 },
    { "NdrProxyForwardingFunction31", (void *)tt_combase_ndr_fwd31 },
    { "NdrProxyForwardingFunction32", (void *)tt_combase_ndr_fwd32 },
    { "NdrExtStubInitialize",      (void *)tt_combase_ndr_ext_sbuf_init },
    { "NdrOleDllGetClassObject",   (void *)tt_combase_ndr_ole_dll_gco   },
    { "NdrOleInitializeExtension", (void *)tt_combase_ndr_ole_init_ext  },
    { "NdrpFindInterface",         (void *)tt_combase_ndr_find_iface    },
    TT_X(HSTRING_UserSize64),
    TT_X(HSTRING_UserMarshal64),
    TT_X(HSTRING_UserUnmarshal64),
    TT_X(HSTRING_UserFree64))

/* Registered in ole32 so loader.cpp:710 automatically exports all 5 on BOTH ole32.dll and combase.dll */
TT_EXPORTS("ole32", ole32_combase_shared_ext,
    TT_X(CoQueryAuthenticationServices),
    TT_X(CoUnloadingWOW),
    TT_X(EnableHookObject),
    TT_X(GetHookInterface),
    TT_X(UpdateDCOMSettings))
