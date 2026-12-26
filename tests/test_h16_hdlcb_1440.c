/*
 * Hunt-16 Handle-Callback UAF & P6A Satellite Post-AppCall / Guest-Heap Regression Test:
 *   - SIB-H16HC-1  (src/ndr_ext.cpp): MesHandle refcount/pin across callbacks vs MesHandleFree
 *   - H16N-13 / SIB-H16IO-18 (src/ndr_ext.cpp): Create{Proxy,Stub}FromTypeInfo *riid snapshot + NdrProxy* probes/poke
 *   - SIB-H16HC-4  (src/ntdll_rtl_range.cpp): RtlIsRangeAvailable / RtlFindRange UAF across conflict callback
 *   - SIB-H16HC-6  (src/dpa.cpp): DPA/DSA UAF & double-free across callbacks + HeapReAlloc
 *   - SIB-H16IO-22 (src/dpa.cpp): DPA_LoadStream post-AppCall raw *phdpa write
 *   - H16N-11      (src/ntdll_memstream.cpp): RtlCopy{,OutOfProcess}MemoryStreamTo post-AppCall raw I/O & This reprobe
 *   - H16N-12(1)   (src/eat_grouped_sat.cpp): fontsub!MergeFontPackage post-AppCall raw src/dest I/O
 *   - H16N-12(2)   (src/msdmo.cpp): MoDuplicateMediaType post-AppCall raw *ppmtDest write + leak
 *   - H16N-12(3)   (src/ordinals_win26100.cpp): shell32!#212 Printers_AddPrinterPropPages post-AppCall raw lpsh write
 *   - H16N-14      (src/avicap32.cpp): WM_CAP_GRAB_FRAME guest-addressable frame buffer
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- VEH catch helper for RPC/SEH exceptions ---- */
static jmp_buf g_exc_jb;
static volatile int g_exc_armed = 0;
static volatile DWORD g_exc_code = 0;

static LONG CALLBACK h16_veh(EXCEPTION_POINTERS *ep)
{
    if (g_exc_armed) {
        g_exc_armed = 0;
        g_exc_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_exc_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    int _caught = 0; \
    g_exc_code = 0; \
    if (setjmp(g_exc_jb) == 0) { \
        g_exc_armed = 1; \
        stmt; \
        g_exc_armed = 0; \
    } else { \
        _caught = 1; \
    } \
    _caught; \
})

static void spray_heap_cc(void)
{
    HANDLE h = GetProcessHeap();
    void *ptrs[32];
    for (int i = 0; i < 32; i++) {
        ptrs[i] = HeapAlloc(h, 0, 64);
        if (ptrs[i]) memset(ptrs[i], 0xCC, 64);
    }
    for (int i = 0; i < 32; i++) {
        if (ptrs[i]) HeapFree(h, 0, ptrs[i]);
    }
}

/* ==================================================================
 * 1. SIB-H16HC-1 (src/ndr_ext.cpp): MesHandle UAF across callbacks
 * ================================================================== */
typedef LONG (WINAPI *pfn_MesEncodeIncrementalHandleCreate)(void *, void *, void *, void **);
typedef LONG (WINAPI *pfn_MesDecodeIncrementalHandleCreate)(void *, void *, void **);
typedef LONG (WINAPI *pfn_MesEncodeDynBufferHandleCreate)(char **, ULONG *, void **);
typedef LONG (WINAPI *pfn_MesHandleFree)(void *);
typedef void (WINAPI *pfn_NdrMesSimpleTypeEncode)(void *, const void *, const void *, short);
typedef void (WINAPI *pfn_NdrMesSimpleTypeDecode)(void *, void *, short);

static pfn_MesHandleFree g_MesHandleFree = NULL;
static void *g_mes_to_free = NULL;
static char g_mes_inc_buf[128];
static volatile int g_mes_write_called = 0;
static volatile int g_mes_read_calls = 0;
static void *g_mes_unmap_page = NULL;
static void *g_mes_unmap_desc = NULL;
static ULONG *g_mes_inflate_sz = NULL;
static char **g_mes_alias_dyn = NULL;
static volatile int g_mes_free_called = 0;
static void *g_mes_last_freed = NULL;

static void WINAPI mes_alloc_free_handle(void *state, char **pbuf, unsigned int *psize)
{
    (void)state;
    if (g_mes_to_free) {
        void *h = g_mes_to_free;
        g_mes_to_free = NULL;
        g_MesHandleFree(h);
    }
    *pbuf = g_mes_inc_buf;
    *psize = sizeof(g_mes_inc_buf);
}

static void WINAPI mes_write_cb(void *state, char *buf, unsigned int size)
{
    (void)state; (void)buf; (void)size;
    g_mes_write_called++;
}

static void WINAPI mes_read_free_handle(void *state, char **pbuf, unsigned int *psize)
{
    (void)state;
    g_mes_read_calls++;
    if (g_mes_to_free) {
        void *h = g_mes_to_free;
        g_mes_to_free = NULL;
        g_MesHandleFree(h);
    }
    /* Provide valid 16-byte pickling header: version 1, endianness, payload_len=4 */
    memset(g_mes_inc_buf, 0, sizeof(g_mes_inc_buf));
    g_mes_inc_buf[0] = 1;
    g_mes_inc_buf[1] = 0x10;
    g_mes_inc_buf[2] = 0x08;
    *(ULONG *)(g_mes_inc_buf + 8) = 4;
    *pbuf = g_mes_inc_buf;
    if (*psize < 16) *psize = 16;
}

static void *WINAPI mes_dyn_alloc_free_and_unmap(size_t sz)
{
    if (g_mes_to_free) {
        void *h = g_mes_to_free;
        g_mes_to_free = NULL;
        g_MesHandleFree(h);
    }
    if (g_mes_unmap_desc) {
        void *pg = g_mes_unmap_desc;
        g_mes_unmap_desc = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    if (g_mes_unmap_page) {
        void *pg = g_mes_unmap_page;
        g_mes_unmap_page = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    void *ret = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
    if (g_mes_inflate_sz) {
        *g_mes_inflate_sz = 99999u;
        g_mes_inflate_sz = NULL;
    }
    if (g_mes_alias_dyn && ret) {
        *g_mes_alias_dyn = (char *)ret;
        g_mes_alias_dyn = NULL;
    }
    return ret;
}

static void WINAPI mes_dyn_free(void *p)
{
    g_mes_free_called++;
    g_mes_last_freed = p;
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

struct test_midl_stub_desc {
    const void *RpcInterfaceInformation;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    void *implicit_handle;
    const void *apfnNdrRundownRoutines;
    const void *aGenericBindingRoutinePairs;
    const void *apfnExprEval;
    const void *aXmitQuintuple;
    const unsigned char *pFormatTypes;
    int fCheckBounds;
    ULONG Version;
    void *pMallocFreeStruct;
    LONG MIDLVersion;
    const void *CommFaultOffsets;
    const void *aUserMarshalQuadruple;
    const void *NotifyRoutineTable;
    ULONG_PTR mFlags;
    const void *CsRoutineTables, *ProxyServerInfo, *pExprInfo;
};

static void test_ndr_mes_uaf(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4");
    if (!rpc) return;

    pfn_MesEncodeIncrementalHandleCreate pEncInc = (pfn_MesEncodeIncrementalHandleCreate)GetProcAddress(rpc, "MesEncodeIncrementalHandleCreate");
    pfn_MesDecodeIncrementalHandleCreate pDecInc = (pfn_MesDecodeIncrementalHandleCreate)GetProcAddress(rpc, "MesDecodeIncrementalHandleCreate");
    pfn_MesEncodeDynBufferHandleCreate pEncDyn = (pfn_MesEncodeDynBufferHandleCreate)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate");
    g_MesHandleFree = (pfn_MesHandleFree)GetProcAddress(rpc, "MesHandleFree");
    pfn_NdrMesSimpleTypeEncode pSimEnc = (pfn_NdrMesSimpleTypeEncode)GetProcAddress(rpc, "NdrMesSimpleTypeEncode");
    pfn_NdrMesSimpleTypeDecode pSimDec = (pfn_NdrMesSimpleTypeDecode)GetProcAddress(rpc, "NdrMesSimpleTypeDecode");
    CHECK(pEncInc && pDecInc && pEncDyn && g_MesHandleFree && pSimEnc && pSimDec, "resolve Mes* exports");
    if (!pEncInc || !pDecInc || !pEncDyn || !g_MesHandleFree || !pSimEnc || !pSimDec) return;

    /* 1a: Incremental encode where alloc_fn frees handle -> must raise RPC_S_INVALID_ARG, not UAF or call write_fn */
    void *h = NULL;
    CHECK(pEncInc(NULL, (void *)mes_alloc_free_handle, (void *)mes_write_cb, &h) == 0 && h != NULL, "MesEncodeIncrementalHandleCreate");
    if (h) {
        struct test_midl_stub_desc desc;
        memset(&desc, 0, sizeof(desc));
        DWORD val = 0x12345678u;
        g_mes_to_free = h;
        g_mes_write_called = 0;
        int caught = CATCH_EXC(pSimEnc(h, &desc, &val, 4));
        CHECK(caught && g_exc_code == 87 /* RPC_S_INVALID_ARG */ && g_mes_write_called == 0,
              "SIB-H16HC-1 inc encode free-in-alloc: caught=%d code=%lu writes=%d",
              caught, (unsigned long)g_exc_code, (int)g_mes_write_called);
    }

    /* 1b: Incremental decode where read_fn frees handle -> must stop before 2nd read_fn and raise RPC_S_INVALID_ARG */
    h = NULL;
    CHECK(pDecInc(NULL, (void *)mes_read_free_handle, &h) == 0 && h != NULL, "MesDecodeIncrementalHandleCreate");
    if (h) {
        DWORD out = 0;
        g_mes_to_free = h;
        g_mes_read_calls = 0;
        int caught = CATCH_EXC(pSimDec(h, &out, 4));
        CHECK(caught && g_exc_code == 87 && g_mes_read_calls == 1,
              "SIB-H16HC-1 inc decode free-in-read: caught=%d code=%lu reads=%d",
              caught, (unsigned long)g_exc_code, (int)g_mes_read_calls);
    }

    /* 1c: Dynamic buffer encode where pfnAllocate frees handle AND unmaps dyn_buf/encoded_size page */
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc mes dyn page");
    if (pg) {
        char **pbuf = (char **)pg;
        ULONG *psz = (ULONG *)((BYTE *)pg + 64);
        *pbuf = NULL;
        *psz = 0;
        h = NULL;
        CHECK(pEncDyn(pbuf, psz, &h) == 0 && h != NULL, "MesEncodeDynBufferHandleCreate");
        if (h) {
            struct test_midl_stub_desc desc;
            memset(&desc, 0, sizeof(desc));
            desc.pfnAllocate = mes_dyn_alloc_free_and_unmap;
            desc.pfnFree = mes_dyn_free;
            DWORD val = 0xCAFEBABEu;
            g_mes_to_free = h;
            g_mes_unmap_page = pg;
            g_mes_free_called = 0;
            int caught = CATCH_EXC(pSimEnc(h, &desc, &val, 4));
            CHECK(caught && g_exc_code == 87 && g_mes_free_called >= 1,
                  "SIB-H16HC-1 dyn encode free+unmap: caught=%d code=%lu frees=%d",
                  caught, (unsigned long)g_exc_code, (int)g_mes_free_called);
        }
        if (g_mes_unmap_page) { VirtualFree(g_mes_unmap_page, 0, MEM_RELEASE); g_mes_unmap_page = NULL; }
    }

    /* 1d: Dynamic buffer encode where pfnAllocate unmaps dyn_buf page WITHOUT freeing handle */
    pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pg) {
        char **pbuf = (char **)pg;
        ULONG *psz = (ULONG *)((BYTE *)pg + 64);
        *pbuf = NULL;
        *psz = 0;
        h = NULL;
        CHECK(pEncDyn(pbuf, psz, &h) == 0 && h != NULL, "MesEncodeDynBufferHandleCreate #2");
        if (h) {
            struct test_midl_stub_desc desc;
            memset(&desc, 0, sizeof(desc));
            desc.pfnAllocate = mes_dyn_alloc_free_and_unmap;
            desc.pfnFree = mes_dyn_free;
            DWORD val = 0xDEADBEEFu;
            g_mes_to_free = NULL;
            g_mes_unmap_page = pg;
            g_mes_free_called = 0;
            int caught = CATCH_EXC(pSimEnc(h, &desc, &val, 4));
            CHECK(caught && g_exc_code == 87 && g_mes_free_called >= 1,
                  "SIB-H16HC-1 dyn encode unmap-only: caught=%d code=%lu frees=%d",
                  caught, (unsigned long)g_exc_code, (int)g_mes_free_called);
            g_MesHandleFree(h);
        }
        if (g_mes_unmap_page) { VirtualFree(g_mes_unmap_page, 0, MEM_RELEASE); g_mes_unmap_page = NULL; }
    }

    /* 1e (R1 #3 & #4a): pfnAllocate unmaps desc AND dyn_buf page -> must use sm.pfnFree, not crash on desc, and leave header_done=false */
    typedef SIZE_T (WINAPI *pfn_NdrMesSimpleTypeAlignSize)(void *);
    pfn_NdrMesSimpleTypeAlignSize pAlignSz = (pfn_NdrMesSimpleTypeAlignSize)GetProcAddress(rpc, "NdrMesSimpleTypeAlignSize");
    CHECK(pAlignSz != NULL, "resolve NdrMesSimpleTypeAlignSize");
    pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *desc_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pg && desc_pg && pAlignSz) {
        char **pbuf = (char **)pg;
        ULONG *psz = (ULONG *)((BYTE *)pg + 64);
        *pbuf = NULL; *psz = 0;
        h = NULL;
        CHECK(pEncDyn(pbuf, psz, &h) == 0 && h != NULL, "MesEncodeDynBufferHandleCreate #3");
        if (h) {
            struct test_midl_stub_desc *dp = (struct test_midl_stub_desc *)desc_pg;
            memset(dp, 0, sizeof(*dp));
            dp->pfnAllocate = mes_dyn_alloc_free_and_unmap;
            dp->pfnFree = mes_dyn_free;
            DWORD val = 0x11223344u;
            g_mes_to_free = NULL;
            g_mes_unmap_desc = desc_pg;
            g_mes_unmap_page = pg;
            g_mes_free_called = 0;
            int caught = CATCH_EXC(pSimEnc(h, dp, &val, 4));
            SIZE_T asz = pAlignSz(h);
            CHECK(caught && g_exc_code == 87 && g_mes_free_called >= 1 && asz == 24,
                  "R1 #3/#4a dyn unmap desc+dyn_buf: caught=%d code=%lu frees=%d alignsz=%lu",
                  caught, (unsigned long)g_exc_code, (int)g_mes_free_called, (unsigned long)asz);
            g_MesHandleFree(h);
        }
        if (g_mes_unmap_desc) { VirtualFree(g_mes_unmap_desc, 0, MEM_RELEASE); g_mes_unmap_desc = NULL; }
        if (g_mes_unmap_page) { VirtualFree(g_mes_unmap_page, 0, MEM_RELEASE); g_mes_unmap_page = NULL; }
    }

    /* 1f (R1 #4b & #4c): pfnAllocate inflates *encoded_size on 1st encode & aliases *dyn_buf=new_dyn on 2nd encode */
    {
        char *dbuf = NULL;
        ULONG dsz = 0;
        h = NULL;
        CHECK(pEncDyn(&dbuf, &dsz, &h) == 0 && h != NULL, "MesEncodeDynBufferHandleCreate #4");
        if (h) {
            struct test_midl_stub_desc desc;
            memset(&desc, 0, sizeof(desc));
            desc.pfnAllocate = mes_dyn_alloc_free_and_unmap;
            desc.pfnFree = mes_dyn_free;
            DWORD val = 0x55667788u;
            g_mes_inflate_sz = &dsz;
            g_mes_free_called = 0;
            g_mes_last_freed = NULL;
            int c1 = CATCH_EXC(pSimEnc(h, &desc, &val, 4));
            CHECK(!c1 && dbuf != NULL && dsz == 24,
                  "R1 #4b dyn inflate encoded_size: c1=%d dbuf=%p dsz=%lu", c1, dbuf, (unsigned long)dsz);
            char *first_buf = dbuf;
            g_mes_alias_dyn = &dbuf;
            g_mes_free_called = 0;
            g_mes_last_freed = NULL;
            int c2 = CATCH_EXC(pSimEnc(h, &desc, &val, 4));
            CHECK(!c2 && dbuf != NULL && dbuf != first_buf && g_mes_last_freed != dbuf && g_mes_free_called == 0,
                  "R1 #4c dyn alias *dyn_buf=new_dyn no UAF free: c2=%d dbuf=%p freed=%p calls=%d",
                  c2, dbuf, g_mes_last_freed, (int)g_mes_free_called);
            if (first_buf) HeapFree(GetProcessHeap(), 0, first_buf);
            if (dbuf) HeapFree(GetProcessHeap(), 0, dbuf);
            g_MesHandleFree(h);
        }
    }
}

/* ==================================================================
 * 2. H16N-13 / SIB-H16IO-18 (src/ndr_ext.cpp): TypeInfo & NdrProxy*
 * ================================================================== */
struct fake_typeattr {
    GUID guid;
    DWORD lcid;
    DWORD dwReserved;
    LONG memidConstructor;
    LONG memidDestructor;
    WCHAR *lpstrSchema;
    ULONG cbSizeInstance;
    int typekind;
    WORD cFuncs, cVars, cImplTypes, cbSizeVft, cbAlignment, wTypeFlags, wMajorVerNum, wMinorVerNum;
};
struct fake_ti;
struct fake_ti_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct fake_ti *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct fake_ti *);
    ULONG   (WINAPI *Release)(struct fake_ti *);
    HRESULT (WINAPI *GetTypeAttr)(struct fake_ti *, struct fake_typeattr **);
    void   *pad[15];
    void    (WINAPI *ReleaseTypeAttr)(struct fake_ti *, struct fake_typeattr *);
};
struct fake_ti {
    const struct fake_ti_vtbl *lpVtbl;
    struct fake_typeattr attr;
    void *riid_page;
};

static HRESULT WINAPI fti_qi(struct fake_ti *t, const GUID *r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fti_addref(struct fake_ti *t) { (void)t; return 1; }
static ULONG WINAPI fti_release(struct fake_ti *t) { (void)t; return 1; }
static HRESULT WINAPI fti_get_attr(struct fake_ti *t, struct fake_typeattr **out)
{
    if (t->riid_page) {
        VirtualFree(t->riid_page, 0, MEM_RELEASE);
        t->riid_page = NULL;
    }
    *out = &t->attr;
    return S_OK;
}
static void WINAPI fti_rel_attr(struct fake_ti *t, struct fake_typeattr *a) { (void)t; (void)a; }

static const struct fake_ti_vtbl g_fti_vtbl = {
    fti_qi, fti_addref, fti_release, fti_get_attr, {0}, fti_rel_attr
};

/* Fake IRpcChannelBuffer for NdrProxyGetBuffer / NdrProxySendReceive */
struct fake_chan;
struct fake_chan_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct fake_chan *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct fake_chan *);
    ULONG   (WINAPI *Release)(struct fake_chan *);
    HRESULT (WINAPI *GetBuffer)(struct fake_chan *, void *, const GUID *);
    HRESULT (WINAPI *SendReceive)(struct fake_chan *, void *, ULONG *);
    HRESULT (WINAPI *FreeBuffer)(struct fake_chan *, void *);
    HRESULT (WINAPI *GetDestCtx)(struct fake_chan *, DWORD *, void **);
    HRESULT (WINAPI *IsConnected)(struct fake_chan *);
};
struct fake_chan {
    const struct fake_chan_vtbl *lpVtbl;
    void *sm_page;
    int null_buf_mode;
    BYTE wire_buf[64];
};
struct test_rpc_msg {
    void *Handle;
    ULONG DataRepresentation;
    void *Buffer;
    unsigned BufferLength, ProcNum;
    void *TransferSyntax;
    void *RpcInterfaceInformation, *ReservedForRuntime, *ManagerEpv, *ImportContext;
    ULONG RpcFlags;
};
struct test_stub_msg {
    struct test_rpc_msg *RpcMsg;
    unsigned char *Buffer, *BufferStart, *BufferEnd, *BufferMark;
    ULONG BufferLength, MemorySize;
    unsigned char *Memory;
    unsigned char IsClient, Pad;
    unsigned short uFlags2;
    int ReuseBuffer;
    void *pAllocAllNodesContext, *pPointerQueueState;
    int IgnoreEmbeddedPointers;
    unsigned char *PointerBufferMark;
    unsigned char CorrDespIncrement, uFlags;
    unsigned short UniquePtrCount;
    ULONG_PTR MaxCount;
    ULONG Offset, ActualCount;
    void *pfnAllocate;
    void *pfnFree;
    unsigned char *StackTop, *pPresentedType, *pTransmitType;
    void *SavedHandle;
    const void *StubDesc;
    void *FullPtrXlatTables;
    ULONG FullPtrRefId, PointerLength;
    unsigned bits;
    ULONG dwDestContext;
    void *pvDestContext;
    void *SavedContextHandles;
    LONG ParamNumber;
    struct fake_chan *pRpcChannelBuffer;
    void *pad_tail[16];
};

static HRESULT WINAPI fch_qi(struct fake_chan *c, const GUID *r, void **o) { (void)c; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fch_addref(struct fake_chan *c) { (void)c; return 1; }
static ULONG WINAPI fch_release(struct fake_chan *c) { (void)c; return 1; }
static HRESULT WINAPI fch_getbuf(struct fake_chan *c, void *msg, const GUID *iid)
{
    (void)iid;
    struct test_rpc_msg *m = (struct test_rpc_msg *)msg;
    m->Buffer = c->null_buf_mode ? NULL : c->wire_buf;
    m->BufferLength = c->null_buf_mode ? 32 : 16;
    if (c->sm_page) {
        DWORD old = 0;
        VirtualProtect(c->sm_page, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static HRESULT WINAPI fch_sendrecv(struct fake_chan *c, void *msg, ULONG *st)
{
    struct test_rpc_msg *m = (struct test_rpc_msg *)msg;
    m->Buffer = c->wire_buf;
    m->BufferLength = 16;
    if (st) *st = 0;
    if (c->sm_page) {
        DWORD old = 0;
        VirtualProtect(c->sm_page, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static HRESULT WINAPI fch_freebuf(struct fake_chan *c, void *msg) { (void)c; (void)msg; return S_OK; }
static HRESULT WINAPI fch_getdest(struct fake_chan *c, DWORD *t, void **v) { (void)c; *t = 0; *v = NULL; return S_OK; }
static HRESULT WINAPI fch_isconn(struct fake_chan *c) { (void)c; return S_OK; }

static const struct fake_chan_vtbl g_fch_vtbl = {
    fch_qi, fch_addref, fch_release, fch_getbuf, fch_sendrecv, fch_freebuf, fch_getdest, fch_isconn
};

static void test_ndr_postio(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4");
    if (!rpc) return;

    typedef HRESULT (WINAPI *pfn_CreateProxyTI)(void *, void *, const GUID *, void **, void **);
    typedef HRESULT (WINAPI *pfn_CreateStubTI)(void *, const GUID *, void *, void **);
    typedef void (WINAPI *pfn_NdrProxyFn)(void *, void *);
    pfn_CreateProxyTI pProxyTI = (pfn_CreateProxyTI)GetProcAddress(rpc, "CreateProxyFromTypeInfo");
    pfn_CreateStubTI pStubTI = (pfn_CreateStubTI)GetProcAddress(rpc, "CreateStubFromTypeInfo");
    pfn_NdrProxyFn pGetBuf = (pfn_NdrProxyFn)GetProcAddress(rpc, "NdrProxyGetBuffer");
    pfn_NdrProxyFn pSendRecv = (pfn_NdrProxyFn)GetProcAddress(rpc, "NdrProxySendReceive");
    pfn_NdrProxyFn pFreeBuf = (pfn_NdrProxyFn)GetProcAddress(rpc, "NdrProxyFreeBuffer");
    CHECK(pProxyTI && pStubTI && pGetBuf && pSendRecv && pFreeBuf, "resolve TypeInfo/NdrProxy exports");
    if (!pProxyTI || !pStubTI || !pGetBuf || !pSendRecv || !pFreeBuf) return;

    /* 2a: CreateProxyFromTypeInfo / CreateStubFromTypeInfo with riid unmapped inside GetTypeAttr */
    static const GUID kTestIid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
    for (int pass = 0; pass < 2; pass++) {
        void *riid_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(riid_pg != NULL, "VirtualAlloc riid page");
        if (!riid_pg) continue;
        memcpy(riid_pg, &kTestIid, sizeof(GUID));
        struct fake_ti ti;
        memset(&ti, 0, sizeof(ti));
        ti.lpVtbl = &g_fti_vtbl;
        /* Different guid on attr -> after snapshot compare returns E_NOINTERFACE without crashing on unmapped riid */
        ti.attr.guid = kTestIid;
        ti.attr.guid.Data1 ^= 1;
        ti.riid_page = riid_pg;
        void *out1 = NULL, *out2 = NULL;
        HRESULT hr = (pass == 0)
            ? pProxyTI(&ti, NULL, (const GUID *)riid_pg, &out1, &out2)
            : pStubTI(&ti, (const GUID *)riid_pg, NULL, &out1);
        CHECK(hr == E_NOINTERFACE, "H16N-13 Create%sFromTypeInfo unmapped riid: hr=0x%08lx",
              pass == 0 ? "Proxy" : "Stub", (unsigned long)hr);
    }

    /* 2b: NdrProxyGetBuffer / NdrProxySendReceive / NdrProxyFreeBuffer with unmapped sm */
    void *dead_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(dead_pg != NULL, "VirtualAlloc dead page");
    if (dead_pg) {
        int c1 = CATCH_EXC(pGetBuf((void *)1, dead_pg));
        CHECK(c1 && g_exc_code == 87, "H16N-13 NdrProxyGetBuffer bad sm: c=%d code=%lu", c1, (unsigned long)g_exc_code);
        int c2 = CATCH_EXC(pSendRecv((void *)1, dead_pg));
        CHECK(c2 && g_exc_code == 87, "H16N-13 NdrProxySendReceive bad sm: c=%d code=%lu", c2, (unsigned long)g_exc_code);
        int c3 = CATCH_EXC(pFreeBuf((void *)1, dead_pg));
        CHECK(!c3, "H16N-13 NdrProxyFreeBuffer bad sm no crash: c=%d", c3);
        VirtualFree(dead_pg, 0, MEM_RELEASE);
    }

    /* 2c: NdrProxyGetBuffer & NdrProxySendReceive where channel makes sm PAGE_READONLY */
    void *sm_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sm_pg != NULL, "VirtualAlloc sm page");
    if (sm_pg) {
        struct fake_chan ch;
        memset(&ch, 0, sizeof(ch));
        ch.lpVtbl = &g_fch_vtbl;
        ch.sm_page = sm_pg;

        struct test_rpc_msg rm;
        memset(&rm, 0, sizeof(rm));

        /* Fake proxy object whose vtbl[-1] points to &kTestIid */
        const void *fake_vtbl_mem[2] = { &kTestIid, NULL };
        void *fake_proxy_obj = (void *)&fake_vtbl_mem[1];

        struct test_stub_msg *sm = (struct test_stub_msg *)sm_pg;
        memset(sm, 0, sizeof(*sm));
        sm->RpcMsg = &rm;
        sm->pRpcChannelBuffer = &ch;
        sm->BufferLength = 16;

        int c1 = CATCH_EXC(pGetBuf(&fake_proxy_obj, sm));
        CHECK(c1 && g_exc_code == 87, "H16N-13 NdrProxyGetBuffer RO sm after GetBuffer: c=%d code=%lu", c1, (unsigned long)g_exc_code);

        DWORD old = 0;
        VirtualProtect(sm_pg, 4096, PAGE_READWRITE, &old);
        memset(sm, 0, sizeof(*sm));
        sm->RpcMsg = &rm;
        sm->pRpcChannelBuffer = &ch;
        sm->BufferLength = 16;
        int c2 = CATCH_EXC(pSendRecv(&fake_proxy_obj, sm));
        CHECK(c2 && g_exc_code == 87, "H16N-13 NdrProxySendReceive RO sm after SendReceive: c=%d code=%lu", c2, (unsigned long)g_exc_code);

        /* 2d (R1 #5): NdrProxyGetBuffer with channel returning S_OK + NULL Buffer + non-zero BufferLength */
        VirtualProtect(sm_pg, 4096, PAGE_READWRITE, &old);
        memset(sm, 0, sizeof(*sm));
        ch.sm_page = NULL;
        ch.null_buf_mode = 1;
        sm->RpcMsg = &rm;
        sm->pRpcChannelBuffer = &ch;
        sm->BufferLength = 32;
        int c3 = CATCH_EXC(pGetBuf(&fake_proxy_obj, sm));
        CHECK(!c3 && sm->Buffer == NULL && sm->BufferStart == NULL && sm->BufferEnd == NULL,
              "R1 #5 NdrProxyGetBuffer NULL buf+len: c=%d buf=%p end=%p", c3, sm->Buffer, sm->BufferEnd);

        VirtualFree(sm_pg, 0, MEM_RELEASE);
    }
}

/* ==================================================================
 * 3. SIB-H16HC-4 (src/ntdll_rtl_range.cpp): RTL_RANGE_ENTRY_ UAF
 * ================================================================== */
typedef struct __attribute__((aligned(8))) {
    ULONGLONG Start;
    ULONGLONG End;
    void *UserData;
    void *Owner;
    UCHAR Attributes;
    UCHAR Flags;
} TEST_RTL_RANGE;

typedef struct {
    LIST_ENTRY ListHead;
    ULONG Flags;
    ULONG Count;
    ULONG Stamp;
} TEST_RTL_RANGE_LIST;

typedef void (WINAPI *pfn_RtlInitializeRangeList)(TEST_RTL_RANGE_LIST *);
typedef void (WINAPI *pfn_RtlFreeRangeList)(TEST_RTL_RANGE_LIST *);
typedef LONG (WINAPI *pfn_RtlAddRange)(TEST_RTL_RANGE_LIST *, ULONGLONG, ULONGLONG, UCHAR, ULONG, void *, void *);
typedef LONG (WINAPI *pfn_RtlIsRangeAvailable)(TEST_RTL_RANGE_LIST *, ULONGLONG, ULONGLONG, ULONG, UCHAR, void *, void *, BOOLEAN *);
typedef LONG (WINAPI *pfn_RtlFindRange)(TEST_RTL_RANGE_LIST *, ULONGLONG, ULONGLONG, ULONG, ULONG, ULONG, UCHAR, void *, void *, ULONGLONG *);

static pfn_RtlFreeRangeList g_RtlFreeRangeList = NULL;
struct range_cb_ctx {
    TEST_RTL_RANGE_LIST *list;
    BOOLEAN ret_val;
    int calls;
    void *ro_page;
};

static BOOLEAN WINAPI range_free_cb(void *ctx, TEST_RTL_RANGE *r)
{
    struct range_cb_ctx *c = (struct range_cb_ctx *)ctx;
    (void)r;
    c->calls++;
    if (c->calls == 1 && c->list) {
        g_RtlFreeRangeList(c->list);
        spray_heap_cc();
    }
    if (c->ro_page) {
        DWORD old = 0;
        VirtualProtect(c->ro_page, 4096, PAGE_READONLY, &old);
    }
    return c->ret_val;
}

static void test_rtl_range_uaf(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle ntdll");
    if (!nt) return;
    pfn_RtlInitializeRangeList pInit = (pfn_RtlInitializeRangeList)GetProcAddress(nt, "RtlInitializeRangeList");
    g_RtlFreeRangeList = (pfn_RtlFreeRangeList)GetProcAddress(nt, "RtlFreeRangeList");
    pfn_RtlAddRange pAdd = (pfn_RtlAddRange)GetProcAddress(nt, "RtlAddRange");
    pfn_RtlIsRangeAvailable pAvail = (pfn_RtlIsRangeAvailable)GetProcAddress(nt, "RtlIsRangeAvailable");
    pfn_RtlFindRange pFind = (pfn_RtlFindRange)GetProcAddress(nt, "RtlFindRange");
    CHECK(pInit && g_RtlFreeRangeList && pAdd && pAvail && pFind, "resolve Rtl*Range* exports");
    if (!pInit || !g_RtlFreeRangeList || !pAdd || !pAvail || !pFind) return;

    /* 3a: RtlIsRangeAvailable where conflict callback frees list + sprays heap on 1st of 3 entries */
    TEST_RTL_RANGE_LIST rl;
    pInit(&rl);
    CHECK(pAdd(&rl, 0x1000, 0x1FFF, 0, 0, NULL, (void *)1) == 0, "RtlAddRange 1");
    CHECK(pAdd(&rl, 0x2000, 0x2FFF, 0, 0, NULL, (void *)2) == 0, "RtlAddRange 2");
    CHECK(pAdd(&rl, 0x3000, 0x3FFF, 0, 0, NULL, (void *)3) == 0, "RtlAddRange 3");
    struct range_cb_ctx ctx = { &rl, TRUE, 0, NULL };
    BOOLEAN avail = FALSE;
    LONG st = pAvail(&rl, 0x1000, 0x3FFF, 0, 0, &ctx, (void *)range_free_cb, &avail);
    CHECK(st == 0 && avail == TRUE && ctx.calls >= 1,
          "SIB-H16HC-4 RtlIsRangeAvailable free-in-cb: st=0x%08lx avail=%d calls=%d",
          (unsigned long)st, (int)avail, ctx.calls);
    g_RtlFreeRangeList(&rl);

    /* 3b: RtlFindRange where conflict callback frees list + sprays heap and returns FALSE (conflict) */
    pInit(&rl);
    CHECK(pAdd(&rl, 0x1000, 0x1FFF, 0, 0, NULL, (void *)1) == 0, "RtlAddRange find 1");
    CHECK(pAdd(&rl, 0x2000, 0x2FFF, 0, 0, NULL, (void *)2) == 0, "RtlAddRange find 2");
    struct range_cb_ctx fctx = { &rl, FALSE, 0, NULL };
    ULONGLONG start_out = 0;
    st = pFind(&rl, 0x1000, 0x9FFF, 0x2000, 0x1000, 0, 0, &fctx, (void *)range_free_cb, &start_out);
    CHECK(st == 0 && start_out == 0x3000,
          "SIB-H16HC-4 RtlFindRange free-in-cb: st=0x%08lx start=0x%llx",
          (unsigned long)st, (unsigned long long)start_out);
    g_RtlFreeRangeList(&rl);

    /* 3c: RtlIsRangeAvailable where callback write-protects *available */
    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_pg) {
        pInit(&rl);
        pAdd(&rl, 0x1000, 0x1FFF, 0, 0, NULL, (void *)1);
        struct range_cb_ctx rctx = { NULL, TRUE, 0, ro_pg };
        st = pAvail(&rl, 0x1000, 0x1FFF, 0, 0, &rctx, (void *)range_free_cb, (BOOLEAN *)ro_pg);
        CHECK(st == (LONG)0xC0000005u, "SIB-H16HC-4 RtlIsRangeAvailable RO available: st=0x%08lx", (unsigned long)st);
        g_RtlFreeRangeList(&rl);
        VirtualFree(ro_pg, 0, MEM_RELEASE);
    }
}

/* ==================================================================
 * 4. SIB-H16HC-6 & SIB-H16IO-22 (src/dpa.cpp): DPA/DSA UAF & LoadStream
 * ================================================================== */
typedef void * (WINAPI *pfn_DPA_Create)(int);
typedef BOOL   (WINAPI *pfn_DPA_Destroy)(void *);
typedef int    (WINAPI *pfn_DPA_InsertPtr)(void *, int, void *);
typedef BOOL   (WINAPI *pfn_DPA_Sort)(void *, void *, LPARAM);
typedef int    (WINAPI *pfn_DPA_Search)(void *, void *, int, void *, LPARAM, UINT);
typedef void   (WINAPI *pfn_DPA_EnumCallback)(void *, void *, void *);
typedef void   (WINAPI *pfn_DPA_DestroyCallback)(void *, void *, void *);
typedef BOOL   (WINAPI *pfn_DPA_Merge)(void *, void *, DWORD, void *, void *, LPARAM);
typedef HRESULT(WINAPI *pfn_DPA_LoadStream)(void **, void *, void *, void *);
typedef void * (WINAPI *pfn_DSA_Create)(int, int);
typedef BOOL   (WINAPI *pfn_DSA_Destroy)(void *);
typedef int    (WINAPI *pfn_DSA_InsertItem)(void *, int, void *);
typedef void   (WINAPI *pfn_DSA_EnumCallback)(void *, void *, void *);
typedef void   (WINAPI *pfn_DSA_DestroyCallback)(void *, void *, void *);

static pfn_DPA_Destroy g_DPA_Destroy = NULL;
static pfn_DPA_InsertPtr g_DPA_InsertPtr = NULL;
static pfn_DSA_Destroy g_DSA_Destroy = NULL;

struct dpa_cb_state {
    void *h;
    int calls;
    int mode; /* 0 = destroy + spray, 1 = realloc via inserts, 2 = destroy + SEH throw, 3 = VirtualProtect RO */
    void *ro_page;
};

static int CALLBACK dpa_enum_destroy_cb(void *p, void *data)
{
    struct dpa_cb_state *s = (struct dpa_cb_state *)data;
    (void)p;
    s->calls++;
    if (s->calls == 1 && s->h) {
        void *h = s->h;
        s->h = NULL;
        g_DPA_Destroy(h);
        if (s->mode == 2) RaiseException(0xE0160001u, 0, 0, NULL);
        spray_heap_cc();
    }
    return 1;
}

static int CALLBACK dpa_cmp_cb(void *a, void *b, LPARAM lp)
{
    struct dpa_cb_state *s = (struct dpa_cb_state *)lp;
    s->calls++;
    if (s->calls == 1 && s->h) {
        if (s->mode == 0) {
            void *h = s->h;
            s->h = NULL;
            g_DPA_Destroy(h);
            spray_heap_cc();
        } else if (s->mode == 1) {
            for (int k = 0; k < 64; k++)
                g_DPA_InsertPtr(s->h, 0x7FFFFFFF, (void *)(uintptr_t)(100 + k));
        } else if (s->mode == 3 && s->ro_page) {
            DWORD old = 0;
            VirtualProtect(s->ro_page, 4096, PAGE_READONLY, &old);
        }
    }
    uintptr_t ua = (uintptr_t)a, ub = (uintptr_t)b;
    return ua < ub ? -1 : (ua > ub ? 1 : 0);
}

static void *CALLBACK dpa_merge_cb(UINT msg, void *p1, void *p2, LPARAM lp)
{
    struct dpa_cb_state *s = (struct dpa_cb_state *)lp;
    (void)msg; (void)p2;
    if (s && s->mode == 3 && s->ro_page) {
        DWORD old = 0;
        VirtualProtect(s->ro_page, 4096, PAGE_READONLY, &old);
    }
    return p1;
}

static int CALLBACK dsa_enum_destroy_cb(void *p, void *data)
{
    struct dpa_cb_state *s = (struct dpa_cb_state *)data;
    (void)p;
    s->calls++;
    if (s->calls == 1 && s->h) {
        void *h = s->h;
        s->h = NULL;
        g_DSA_Destroy(h);
        if (s->mode == 2) RaiseException(0xE0160002u, 0, 0, NULL);
        spray_heap_cc();
    }
    return 1;
}

/* Fake IStream for DPA_LoadStream */
struct dpa_stm;
struct dpa_stm_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct dpa_stm *, const void *, void **);
    ULONG   (WINAPI *AddRef)(struct dpa_stm *);
    ULONG   (WINAPI *Release)(struct dpa_stm *);
    HRESULT (WINAPI *Read)(struct dpa_stm *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(struct dpa_stm *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(struct dpa_stm *, int64_t, DWORD, uint64_t *);
};
struct dpa_stm {
    const struct dpa_stm_vtbl *lpVtbl;
    uint64_t pos;
    BYTE hdr[12];
};
static HRESULT WINAPI dstm_qi(struct dpa_stm *s, const void *r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dstm_addref(struct dpa_stm *s) { (void)s; return 1; }
static ULONG WINAPI dstm_rel(struct dpa_stm *s) { (void)s; return 1; }
static HRESULT WINAPI dstm_read(struct dpa_stm *s, void *pv, ULONG cb, ULONG *rd)
{
    ULONG avail = s->pos < sizeof(s->hdr) ? (ULONG)(sizeof(s->hdr) - s->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, s->hdr + s->pos, n);
    s->pos += n;
    if (rd) *rd = n;
    return S_OK;
}
static HRESULT WINAPI dstm_write(struct dpa_stm *s, const void *pv, ULONG cb, ULONG *wr) { (void)s; (void)pv; (void)cb; if (wr) *wr = 0; return E_NOTIMPL; }
static HRESULT WINAPI dstm_seek(struct dpa_stm *s, int64_t move, DWORD origin, uint64_t *newpos)
{
    if (origin == 0) s->pos = (uint64_t)move;
    if (newpos) *newpos = s->pos;
    return S_OK;
}
static const struct dpa_stm_vtbl g_dstm_vtbl = { dstm_qi, dstm_addref, dstm_rel, dstm_read, dstm_write, dstm_seek };

struct dpa_stream_info { int iPos; void *pvItem; };
static HRESULT WINAPI dpa_load_unmap_pfn(struct dpa_stream_info *info, void *pstream, void *inst)
{
    (void)pstream;
    void **pg_slot = (void **)inst;
    if (*pg_slot) {
        VirtualFree(*pg_slot, 0, MEM_RELEASE);
        *pg_slot = NULL;
    }
    info->pvItem = (void *)0x1234;
    return S_OK;
}

static void test_dpa_dsa(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary comctl32");
    if (!cc) return;

    pfn_DPA_Create pCreate = (pfn_DPA_Create)GetProcAddress(cc, "DPA_Create");
    g_DPA_Destroy = (pfn_DPA_Destroy)GetProcAddress(cc, "DPA_Destroy");
    g_DPA_InsertPtr = (pfn_DPA_InsertPtr)GetProcAddress(cc, "DPA_InsertPtr");
    pfn_DPA_Sort pSort = (pfn_DPA_Sort)GetProcAddress(cc, "DPA_Sort");
    pfn_DPA_Search pSearch = (pfn_DPA_Search)GetProcAddress(cc, "DPA_Search");
    pfn_DPA_EnumCallback pEnum = (pfn_DPA_EnumCallback)GetProcAddress(cc, "DPA_EnumCallback");
    pfn_DPA_DestroyCallback pDestCb = (pfn_DPA_DestroyCallback)GetProcAddress(cc, "DPA_DestroyCallback");
    pfn_DPA_Merge pMerge = (pfn_DPA_Merge)GetProcAddress(cc, "DPA_Merge");
    pfn_DPA_LoadStream pLoadStm = (pfn_DPA_LoadStream)GetProcAddress(cc, "DPA_LoadStream");
    pfn_DSA_Create pDsaCreate = (pfn_DSA_Create)GetProcAddress(cc, "DSA_Create");
    g_DSA_Destroy = (pfn_DSA_Destroy)GetProcAddress(cc, "DSA_Destroy");
    pfn_DSA_InsertItem pDsaIns = (pfn_DSA_InsertItem)GetProcAddress(cc, "DSA_InsertItem");
    pfn_DSA_EnumCallback pDsaEnum = (pfn_DSA_EnumCallback)GetProcAddress(cc, "DSA_EnumCallback");
    pfn_DSA_DestroyCallback pDsaDestCb = (pfn_DSA_DestroyCallback)GetProcAddress(cc, "DSA_DestroyCallback");
    CHECK(pCreate && g_DPA_Destroy && g_DPA_InsertPtr && pSort && pSearch && pEnum && pDestCb &&
          pMerge && pLoadStm && pDsaCreate && g_DSA_Destroy && pDsaIns && pDsaEnum && pDsaDestCb,
          "resolve DPA/DSA exports");
    if (!pCreate || !g_DPA_Destroy || !g_DPA_InsertPtr || !pSort || !pSearch || !pEnum || !pDestCb ||
        !pMerge || !pLoadStm || !pDsaCreate || !g_DSA_Destroy || !pDsaIns || !pDsaEnum || !pDsaDestCb) return;

    /* 4a: DPA_EnumCallback destroying DPA inside callback */
    void *d = pCreate(4);
    for (int i = 1; i <= 5; i++) g_DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)i);
    struct dpa_cb_state st = { d, 0, 0 };
    pEnum(d, (void *)dpa_enum_destroy_cb, &st);
    CHECK(st.calls == 1, "SIB-H16HC-6 DPA_EnumCallback stop after destroy: calls=%d", st.calls);

    /* 4b: DPA_DestroyCallback destroying DPA inside callback (no double-free / UAF) */
    d = pCreate(4);
    for (int i = 1; i <= 5; i++) g_DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)i);
    st.h = d; st.calls = 0; st.mode = 0;
    pDestCb(d, (void *)dpa_enum_destroy_cb, &st);
    CHECK(st.calls == 1, "SIB-H16HC-6 DPA_DestroyCallback inner destroy: calls=%d", st.calls);

    /* 4c: DPA_Sort destroying DPA inside cmp + DPA_Sort reallocating ptrs inside cmp */
    d = pCreate(4);
    for (int i = 5; i >= 1; i--) g_DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)i);
    st.h = d; st.calls = 0; st.mode = 0;
    BOOL sres = pSort(d, (void *)dpa_cmp_cb, (LPARAM)&st);
    CHECK(sres == FALSE && st.calls >= 1, "SIB-H16HC-6 DPA_Sort inner destroy: res=%d calls=%d", sres, st.calls);

    d = pCreate(4);
    for (int i = 5; i >= 1; i--) g_DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)i);
    st.h = d; st.calls = 0; st.mode = 1;
    sres = pSort(d, (void *)dpa_cmp_cb, (LPARAM)&st);
    CHECK(sres == TRUE && st.calls >= 1, "SIB-H16HC-6 DPA_Sort inner realloc: res=%d calls=%d", sres, st.calls);
    g_DPA_Destroy(d);

    /* 4d: DPA_Search (sorted & linear) destroying DPA inside cmp */
    for (int mode = 0; mode < 2; mode++) {
        d = pCreate(4);
        for (int i = 1; i <= 8; i++) g_DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)(i * 10));
        st.h = d; st.calls = 0; st.mode = 0;
        int idx = pSearch(d, (void *)(uintptr_t)999, 0, (void *)dpa_cmp_cb, (LPARAM)&st, mode ? 1u : 0u);
        CHECK(idx == -1 && st.calls == 1, "SIB-H16HC-6 DPA_Search mode=%d inner destroy: idx=%d calls=%d", mode, idx, st.calls);
    }

    /* 4e: DPA_Merge destroying d1 inside cmp */
    void *d1 = pCreate(4), *d2 = pCreate(4);
    for (int i = 1; i <= 4; i++) {
        g_DPA_InsertPtr(d1, 0x7FFFFFFF, (void *)(uintptr_t)(i * 2));
        g_DPA_InsertPtr(d2, 0x7FFFFFFF, (void *)(uintptr_t)(i * 2 + 1));
    }
    st.h = d1; st.calls = 0; st.mode = 0;
    BOOL mres = pMerge(d1, d2, 1 /* DPAM_SORTED */ | 4 /* DPAM_UNION */, (void *)dpa_cmp_cb, (void *)dpa_merge_cb, (LPARAM)&st);
    CHECK(mres == FALSE && st.calls == 1, "SIB-H16HC-6 DPA_Merge inner destroy: res=%d calls=%d", mres, st.calls);
    g_DPA_Destroy(d2);

    /* 4f: DSA_EnumCallback & DSA_DestroyCallback destroying DSA inside callback */
    void *dsa = pDsaCreate(sizeof(DWORD), 4);
    for (DWORD i = 1; i <= 5; i++) pDsaIns(dsa, 0x7FFFFFFF, &i);
    st.h = dsa; st.calls = 0; st.mode = 0; st.ro_page = NULL;
    pDsaEnum(dsa, (void *)dsa_enum_destroy_cb, &st);
    CHECK(st.calls == 1, "SIB-H16HC-6 DSA_EnumCallback stop after destroy: calls=%d", st.calls);

    dsa = pDsaCreate(sizeof(DWORD), 4);
    for (DWORD i = 1; i <= 5; i++) pDsaIns(dsa, 0x7FFFFFFF, &i);
    st.h = dsa; st.calls = 0; st.mode = 0; st.ro_page = NULL;
    pDsaDestCb(dsa, (void *)dsa_enum_destroy_cb, &st);
    CHECK(st.calls == 1, "SIB-H16HC-6 DSA_DestroyCallback inner destroy: calls=%d", st.calls);

    /* 4f2 (R1 #1): SEH unwind out of DPA_DestroyCallback & DSA_DestroyCallback after inner destroy (off-nosuspend free) */
    d = pCreate(4);
    for (int i = 1; i <= 3; i++) g_DPA_InsertPtr(d, 0x7FFFFFFF, (void *)(uintptr_t)i);
    st.h = d; st.calls = 0; st.mode = 2; st.ro_page = NULL;
    int cdpa = CATCH_EXC(pDestCb(d, (void *)dpa_enum_destroy_cb, &st));
    CHECK(cdpa && g_exc_code == 0xE0160001u && st.calls == 1,
          "R1 #1 DPA_DestroyCallback SEH unwind after destroy: c=%d code=0x%08lx calls=%d",
          cdpa, (unsigned long)g_exc_code, st.calls);

    dsa = pDsaCreate(sizeof(DWORD), 4);
    for (DWORD i = 1; i <= 3; i++) pDsaIns(dsa, 0x7FFFFFFF, &i);
    st.h = dsa; st.calls = 0; st.mode = 2; st.ro_page = NULL;
    int cdsa = CATCH_EXC(pDsaDestCb(dsa, (void *)dsa_enum_destroy_cb, &st));
    CHECK(cdsa && g_exc_code == 0xE0160002u && st.calls == 1,
          "R1 #1 DSA_DestroyCallback SEH unwind after destroy: c=%d code=0x%08lx calls=%d",
          cdsa, (unsigned long)g_exc_code, st.calls);

    /* 4f3 (R1 #2): DPA_Merge with RO d1 in DPAM_INTERSECT & DPAM_UNION -> must return FALSE, no crash */
    {
        struct fake_dpa_hdr { int count; void **ptrs; HANDLE heap; int grow, max; };
        void *ro_d1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ro_d1) {
            void *ptrs1[4] = { (void *)2, (void *)6, NULL, NULL };
            struct fake_dpa_hdr *hd1 = (struct fake_dpa_hdr *)ro_d1;
            hd1->count = 2; hd1->ptrs = ptrs1; hd1->heap = GetProcessHeap(); hd1->grow = 4; hd1->max = 4;
            void *md2 = pCreate(4);
            g_DPA_InsertPtr(md2, 0x7FFFFFFF, (void *)4);

            /* Intersect: cmp makes d1 RO before DPA_DeletePtr */
            struct dpa_cb_state mst = { hd1, 0, 3, ro_d1 };
            BOOL r1 = pMerge(hd1, md2, 1 /* DPAM_SORTED */ | 8 /* DPAM_INTERSECT */, (void *)dpa_cmp_cb, (void *)dpa_merge_cb, (LPARAM)&mst);
            CHECK(r1 == FALSE, "R1 #2 DPA_Merge INTERSECT RO d1: r=%d", r1);

            /* Union: merge(DPAMM_INSERT) makes d1 RO before DPA_InsertPtr */
            DWORD old = 0;
            VirtualProtect(ro_d1, 4096, PAGE_READWRITE, &old);
            hd1->count = 1; ptrs1[0] = (void *)2;
            mst.h = hd1; mst.calls = 0; mst.mode = 3; mst.ro_page = ro_d1;
            BOOL r2 = pMerge(hd1, md2, 1 /* DPAM_SORTED */ | 4 /* DPAM_UNION */, (void *)dpa_cmp_cb, (void *)dpa_merge_cb, (LPARAM)&mst);
            CHECK(r2 == FALSE, "R1 #2 DPA_Merge UNION RO d1: r=%d", r2);

            g_DPA_Destroy(md2);
            VirtualFree(ro_d1, 0, MEM_RELEASE);
        }
    }

    /* 4g: SIB-H16IO-22 DPA_LoadStream post-AppCall raw *phdpa write */
    void *phdpa_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(phdpa_pg != NULL, "VirtualAlloc phdpa page");
    if (phdpa_pg) {
        struct dpa_stm stm;
        memset(&stm, 0, sizeof(stm));
        stm.lpVtbl = &g_dstm_vtbl;
        DWORD *h32 = (DWORD *)stm.hdr;
        h32[0] = 12; /* dwSize */
        h32[1] = 1;  /* dwVersion */
        h32[2] = 1;  /* dwItems */
        void *pg_ref = phdpa_pg;
        HRESULT hr = pLoadStm((void **)phdpa_pg, (void *)dpa_load_unmap_pfn, &stm, &pg_ref);
        CHECK(FAILED(hr), "SIB-H16IO-22 DPA_LoadStream unmapped phdpa: hr=0x%08lx", (unsigned long)hr);
        if (pg_ref) VirtualFree(pg_ref, 0, MEM_RELEASE);
    }
}

/* ==================================================================
 * 5. H16N-11 (src/ntdll_memstream.cpp): RtlCopy{,OutOfProcess}MemoryStreamTo
 * ================================================================== */
typedef struct {
    const void *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    void *FinalRelease;
    HANDLE ProcessHandle;
} TEST_RTL_MEMSTREAM;

struct ms_target;
struct ms_target_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct ms_target *, const void *, void **);
    ULONG   (WINAPI *AddRef)(struct ms_target *);
    ULONG   (WINAPI *Release)(struct ms_target *);
    HRESULT (WINAPI *Read)(struct ms_target *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(struct ms_target *, const void *, ULONG, ULONG *);
    void   *pad[9];
};
struct ms_target {
    const struct ms_target_vtbl *lpVtbl;
    void *ro_page;
    void *unmap_page;
};
static HRESULT WINAPI mst_qi(struct ms_target *t, const void *r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mst_addref(struct ms_target *t) { (void)t; return 1; }
static ULONG WINAPI mst_rel(struct ms_target *t) { (void)t; return 1; }
static HRESULT WINAPI mst_read(struct ms_target *t, void *pv, ULONG cb, ULONG *rd) { (void)t; (void)pv; (void)cb; (void)rd; return E_NOTIMPL; }
static HRESULT WINAPI mst_write(struct ms_target *t, const void *pv, ULONG cb, ULONG *wr)
{
    (void)pv;
    if (wr) *wr = cb;
    if (t->ro_page) {
        DWORD old = 0;
        VirtualProtect(t->ro_page, 4096, PAGE_READONLY, &old);
    }
    if (t->unmap_page) {
        void *pg = t->unmap_page;
        t->unmap_page = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    return S_OK;
}
static const struct ms_target_vtbl g_mst_vtbl = { mst_qi, mst_addref, mst_rel, mst_read, mst_write, {0} };

static void test_memstream_postio(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return;
    typedef void (WINAPI *pfn_InitMS)(TEST_RTL_MEMSTREAM *);
    typedef HRESULT (WINAPI *pfn_CopyMS)(void *, void *, uint64_t, uint64_t *, uint64_t *);
    pfn_InitMS pInit = (pfn_InitMS)GetProcAddress(nt, "RtlInitMemoryStream");
    pfn_InitMS pInitOop = (pfn_InitMS)GetProcAddress(nt, "RtlInitOutOfProcessMemoryStream");
    pfn_CopyMS pCopy = (pfn_CopyMS)GetProcAddress(nt, "RtlCopyMemoryStreamTo");
    pfn_CopyMS pCopyOop = (pfn_CopyMS)GetProcAddress(nt, "RtlCopyOutOfProcessMemoryStreamTo");
    CHECK(pInit && pInitOop && pCopy && pCopyOop, "resolve Rtl*MemoryStream* exports");
    if (!pInit || !pInitOop || !pCopy || !pCopyOop) return;

    BYTE data[32] = "hello-memstream-test-payload!!!";

    /* 5a: RtlCopyMemoryStreamTo -> Target->Write protects BytesRead page */
    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_pg) {
        TEST_RTL_MEMSTREAM ms;
        memset(&ms, 0, sizeof(ms));
        pInit(&ms);
        ms.Begin = ms.Current = data;
        ms.End = data + 16;
        struct ms_target tgt = { &g_mst_vtbl, ro_pg, NULL };
        uint64_t written = 0;
        HRESULT hr = pCopy(&ms, &tgt, 16, (uint64_t *)ro_pg, &written);
        CHECK(hr == E_POINTER, "H16N-11 RtlCopyMemoryStreamTo RO BytesRead: hr=0x%08lx", (unsigned long)hr);
        VirtualFree(ro_pg, 0, MEM_RELEASE);
    }

    /* 5b: RtlCopyMemoryStreamTo -> Target->Write unmaps This stream page */
    void *ms_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ms_pg) {
        TEST_RTL_MEMSTREAM *ms = (TEST_RTL_MEMSTREAM *)ms_pg;
        memset(ms, 0, sizeof(*ms));
        pInit(ms);
        ms->Begin = ms->Current = data;
        ms->End = data + 16;
        struct ms_target tgt = { &g_mst_vtbl, NULL, ms_pg };
        uint64_t rd = 0, wr = 0;
        HRESULT hr = pCopy(ms, &tgt, 16, &rd, &wr);
        CHECK(FAILED(hr), "H16N-11 RtlCopyMemoryStreamTo unmapped This: hr=0x%08lx", (unsigned long)hr);
        if (tgt.unmap_page) VirtualFree(tgt.unmap_page, 0, MEM_RELEASE);
    }

    /* 5c: RtlCopyOutOfProcessMemoryStreamTo -> Target->Write protects BytesWritten page */
    ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_pg) {
        TEST_RTL_MEMSTREAM ms;
        memset(&ms, 0, sizeof(ms));
        pInitOop(&ms);
        ms.Begin = ms.Current = data;
        ms.End = data + 16;
        ms.ProcessHandle = GetCurrentProcess();
        struct ms_target tgt = { &g_mst_vtbl, ro_pg, NULL };
        uint64_t rd = 0;
        HRESULT hr = pCopyOop(&ms, &tgt, 16, &rd, (uint64_t *)ro_pg);
        CHECK(hr == E_POINTER, "H16N-11 RtlCopyOutOfProcessMemoryStreamTo RO BytesWritten: hr=0x%08lx", (unsigned long)hr);
        VirtualFree(ro_pg, 0, MEM_RELEASE);
    }
}

/* ==================================================================
 * 6. H16N-12(1) (src/eat_grouped_sat.cpp): fontsub!MergeFontPackage
 * ================================================================== */
static void *g_fs_unmap_src = NULL;
static void *g_fs_ro_dest = NULL;
static volatile int g_fs_freed = 0;

static void *__cdecl fs_alloc_evil(size_t sz)
{
    if (g_fs_unmap_src) {
        void *p = g_fs_unmap_src;
        g_fs_unmap_src = NULL;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    if (g_fs_ro_dest) {
        DWORD old = 0;
        VirtualProtect(g_fs_ro_dest, 4096, PAGE_READONLY, &old);
    }
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
}
static void *__cdecl fs_realloc_dummy(void *p, size_t sz) { return HeapReAlloc(GetProcessHeap(), 0, p, sz); }
static void __cdecl fs_free_track(void *p) { g_fs_freed++; if (p) HeapFree(GetProcessHeap(), 0, p); }

static void test_fontsub_postio(void)
{
    HMODULE hf = LoadLibraryA("fontsub.dll");
    CHECK(hf != NULL, "LoadLibrary fontsub");
    if (!hf) return;
    typedef ULONG (__cdecl *pfn_MergeFontPackage)(const unsigned char *, ULONG, const unsigned char *, ULONG,
                                                  unsigned char **, ULONG *, ULONG *, unsigned short,
                                                  void *, void *, void *, void *);
    pfn_MergeFontPackage pMerge = (pfn_MergeFontPackage)GetProcAddress(hf, "MergeFontPackage");
    CHECK(pMerge != NULL, "GetProcAddress MergeFontPackage");
    if (!pMerge) return;

    /* 6a: alloc_fn unmaps src page -> must not SIGSEGV, must call free_fn, return 1000 */
    void *src_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (src_pg) {
        memset(src_pg, 'A', 64);
        unsigned char *out = NULL;
        ULONG dsz = 0, wr = 0;
        g_fs_unmap_src = src_pg;
        g_fs_ro_dest = NULL;
        g_fs_freed = 0;
        ULONG rc = pMerge((const unsigned char *)src_pg, 64, NULL, 0, &out, &dsz, &wr, 0,
                          (void *)fs_alloc_evil, (void *)fs_realloc_dummy, (void *)fs_free_track, NULL);
        CHECK(rc == 1000 && g_fs_freed == 1 && out == NULL,
              "H16N-12(1) MergeFontPackage unmap src: rc=%lu freed=%d out=%p", (unsigned long)rc, (int)g_fs_freed, out);
        if (g_fs_unmap_src) { VirtualFree(g_fs_unmap_src, 0, MEM_RELEASE); g_fs_unmap_src = NULL; }
    }

    /* 6b: alloc_fn makes dest_buf page PAGE_READONLY -> must not SIGSEGV, must call free_fn, return 1000 */
    void *dst_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (dst_pg) {
        unsigned char src[32];
        memset(src, 'B', sizeof(src));
        unsigned char **pout = (unsigned char **)dst_pg;
        ULONG dsz = 0, wr = 0;
        g_fs_unmap_src = NULL;
        g_fs_ro_dest = dst_pg;
        g_fs_freed = 0;
        ULONG rc = pMerge(src, sizeof(src), NULL, 0, pout, &dsz, &wr, 0,
                          (void *)fs_alloc_evil, (void *)fs_realloc_dummy, (void *)fs_free_track, NULL);
        CHECK(rc == 1000 && g_fs_freed == 1,
              "H16N-12(1) MergeFontPackage RO dest_buf: rc=%lu freed=%d", (unsigned long)rc, (int)g_fs_freed);
        g_fs_ro_dest = NULL;
        VirtualFree(dst_pg, 0, MEM_RELEASE);
    }
}

/* ==================================================================
 * 7. H16N-12(2) (src/msdmo.cpp): MoDuplicateMediaType post-AppCall raw write
 * ================================================================== */
struct dmo_mt {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
};

struct dmo_unk;
struct dmo_unk_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct dmo_unk *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct dmo_unk *);
    ULONG   (WINAPI *Release)(struct dmo_unk *);
};
struct dmo_unk {
    const struct dmo_unk_vtbl *lpVtbl;
    LONG refs;
    void *ro_page;
};
static HRESULT WINAPI dunk_qi(struct dmo_unk *u, const GUID *r, void **o) { (void)u; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dunk_addref(struct dmo_unk *u)
{
    LONG r = InterlockedIncrement(&u->refs);
    if (u->ro_page) {
        DWORD old = 0;
        VirtualProtect(u->ro_page, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)r;
}
static ULONG WINAPI dunk_rel(struct dmo_unk *u) { return (ULONG)InterlockedDecrement(&u->refs); }
static const struct dmo_unk_vtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_rel };

static void test_msdmo_postio(void)
{
    HMODULE hm = LoadLibraryA("msdmo.dll");
    CHECK(hm != NULL, "LoadLibrary msdmo");
    if (!hm) return;
    typedef HRESULT (WINAPI *pfn_MoDup)(struct dmo_mt **, const struct dmo_mt *);
    pfn_MoDup pDup = (pfn_MoDup)GetProcAddress(hm, "MoDuplicateMediaType");
    CHECK(pDup != NULL, "GetProcAddress MoDuplicateMediaType");
    if (!pDup) return;

    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_pg != NULL, "VirtualAlloc dmo ro page");
    if (!ro_pg) return;

    struct dmo_unk u = { &g_dunk_vtbl, 1, ro_pg };
    BYTE fmt[16] = { 1, 2, 3, 4 };
    struct dmo_mt src;
    memset(&src, 0, sizeof(src));
    src.pUnk = (IUnknown *)&u;
    src.cbFormat = sizeof(fmt);
    src.pbFormat = fmt;

    HRESULT hr = pDup((struct dmo_mt **)ro_pg, &src);
    CHECK(hr == E_POINTER && u.refs == 1,
          "H16N-12(2) MoDuplicateMediaType RO dest: hr=0x%08lx refs=%ld", (unsigned long)hr, (long)u.refs);
    VirtualFree(ro_pg, 0, MEM_RELEASE);
}

/* ==================================================================
 * 8. H16N-12(3) (src/ordinals_win26100.cpp): shell32!#212 post-AppCall raw lpsh
 * ================================================================== */
static const CLSID CLSID_TestPrinterPsh = { 0x99887766, 0x5544, 0x3322, { 0x11, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x16 } };
static const GUID IID_IShellPropSheetExt_t = { 0x000214E9, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef BOOL (WINAPI *LPFNADDPROPSHEETPAGE_T)(HANDLE, LPARAM);

struct test_pshext;
struct test_pshext_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct test_pshext *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct test_pshext *);
    ULONG   (WINAPI *Release)(struct test_pshext *);
    HRESULT (WINAPI *AddPages)(struct test_pshext *, LPFNADDPROPSHEETPAGE_T, LPARAM);
    HRESULT (WINAPI *ReplacePage)(struct test_pshext *, UINT, LPFNADDPROPSHEETPAGE_T, LPARAM);
};
struct test_pshext {
    const struct test_pshext_vtbl *lpVtbl;
    void *lpsh_page;
    int add_called;
    BOOL add_ret;
};
static HRESULT WINAPI psh_qi(struct test_pshext *p, const GUID *riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IShellPropSheetExt_t)) {
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI psh_addref(struct test_pshext *p) { (void)p; return 1; }
static ULONG WINAPI psh_rel(struct test_pshext *p) { (void)p; return 1; }
static HRESULT WINAPI psh_addpages(struct test_pshext *p, LPFNADDPROPSHEETPAGE_T fn, LPARAM lp)
{
    p->add_called++;
    if (p->lpsh_page) {
        DWORD old = 0;
        VirtualProtect(p->lpsh_page, 4096, PAGE_READONLY, &old);
    }
    p->add_ret = fn((HANDLE)(uintptr_t)0x12345, lp);
    return S_OK;
}
static HRESULT WINAPI psh_replace(struct test_pshext *p, UINT id, LPFNADDPROPSHEETPAGE_T fn, LPARAM lp)
{
    (void)p; (void)id; (void)fn; (void)lp;
    return E_NOTIMPL;
}
static const struct test_pshext_vtbl g_psh_vtbl = { psh_qi, psh_addref, psh_rel, psh_addpages, psh_replace };
static struct test_pshext g_psh_ext = { &g_psh_vtbl, NULL, 0, TRUE };

struct test_cf;
struct test_cf_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct test_cf *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct test_cf *);
    ULONG   (WINAPI *Release)(struct test_cf *);
    HRESULT (WINAPI *CreateInstance)(struct test_cf *, IUnknown *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(struct test_cf *, BOOL);
};
struct test_cf { const struct test_cf_vtbl *lpVtbl; };
static HRESULT WINAPI cf_qi(struct test_cf *c, const GUID *riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) { *ppv = c; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(struct test_cf *c) { (void)c; return 1; }
static ULONG WINAPI cf_rel(struct test_cf *c) { (void)c; return 1; }
static HRESULT WINAPI cf_create(struct test_cf *c, IUnknown *outer, const GUID *riid, void **ppv)
{
    (void)c;
    if (outer) return CLASS_E_NOAGGREGATION;
    return psh_qi(&g_psh_ext, riid, ppv);
}
static HRESULT WINAPI cf_lock(struct test_cf *c, BOOL f) { (void)c; (void)f; return S_OK; }
static const struct test_cf_vtbl g_cf_vtbl = { cf_qi, cf_addref, cf_rel, cf_create, cf_lock };
static struct test_cf g_cf = { &g_cf_vtbl };

struct test_psh_hdr_w {
    DWORD dwSize, dwFlags;
    HWND hwndParent;
    HINSTANCE hInstance;
    uintptr_t icon;
    const WCHAR *pszCaption;
    UINT nPages;
    uintptr_t startPage;
    void **phpage;
    void *pfnCallback;
};

static void test_printers_postio(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibrary shell32");
    if (!sh) return;
    typedef LONG (WINAPI *pfn_AddPrinterPages)(const void *, void *);
    pfn_AddPrinterPages pAddPages = (pfn_AddPrinterPages)GetProcAddress(sh, MAKEINTRESOURCEA(212));
    CHECK(pAddPages != NULL, "GetProcAddress shell32!#212");
    if (!pAddPages) return;

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestPrinterPsh, (IUnknown *)&g_cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject printer psh: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    const WCHAR *key_path = L"Printers\\shellex\\PropertySheetHandlers\\TestH16Psh";
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CLASSES_ROOT, key_path, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS, "RegCreateKeyExW printer handler: %ld", (long)r);
    if (r == ERROR_SUCCESS) {
        const WCHAR *clsid_str = L"{99887766-5544-3322-1100-AABBCCDDEE16}";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_str, (DWORD)((wcslen(clsid_str) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);

        void *lpsh_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(lpsh_pg != NULL, "VirtualAlloc lpsh page");
        if (lpsh_pg) {
            void *pages[8] = {0};
            struct test_psh_hdr_w *hdr = (struct test_psh_hdr_w *)lpsh_pg;
            memset(hdr, 0, sizeof(*hdr));
            hdr->dwSize = sizeof(*hdr);
            hdr->phpage = pages;
            g_psh_ext.lpsh_page = lpsh_pg;
            g_psh_ext.add_called = 0;
            g_psh_ext.add_ret = TRUE;

            LONG added = pAddPages(L"TestPrinter", lpsh_pg);
            CHECK(g_psh_ext.add_called == 1 && g_psh_ext.add_ret == FALSE && added == 0,
                  "H16N-12(3) Printers_AddPrinterPropPages RO lpsh: called=%d ret=%d added=%ld",
                  g_psh_ext.add_called, (int)g_psh_ext.add_ret, (long)added);

            VirtualFree(lpsh_pg, 0, MEM_RELEASE);
        }
        RegDeleteKeyW(HKEY_CLASSES_ROOT, key_path);
    }
    CoRevokeClassObject(cookie);
}

/* ==================================================================
 * 9. H16N-14 (src/avicap32.cpp): WM_CAP_GRAB_FRAME guest heap buffer
 * ================================================================== */
typedef struct {
    BYTE *lpData;
    DWORD dwBufferLength;
    DWORD dwBytesUsed;
    DWORD dwTimeCaptured;
    DWORD_PTR dwUser;
    DWORD dwFlags;
    DWORD_PTR dwReserved[4];
} TEST_VIDEOHDR;

static volatile int g_cap_ran = 0;
static volatile int g_cap_vq_ok = 0;
static volatile int g_cap_heap_ok = 0;
static volatile int g_cap_rvm_ok = 0;
static volatile int g_cap_write_ok = 0;
static volatile int g_cap_addr_ok = 0;
static HANDLE g_cap_tmp_file = INVALID_HANDLE_VALUE;
typedef LONG (WINAPI *pfn_NtReadVirtualMemory_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
static pfn_NtReadVirtualMemory_t g_NtReadVirtualMemory = NULL;

static LRESULT CALLBACK cap_check_guest_mem_cb(HWND hwnd, TEST_VIDEOHDR *vh)
{
    (void)hwnd;
    g_cap_ran++;
    if (!vh || !vh->lpData || vh->dwBufferLength == 0) return TRUE;

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(vh->lpData, &mbi, sizeof(mbi)) == sizeof(mbi) &&
        mbi.State == MEM_COMMIT &&
        mbi.RegionSize > 0) {
        g_cap_vq_ok = 1;
    }
    SIZE_T hsz = HeapSize(GetProcessHeap(), 0, vh->lpData);
    if (hsz != (SIZE_T)-1 && hsz >= vh->dwBufferLength && HeapValidate(GetProcessHeap(), 0, vh->lpData))
        g_cap_heap_ok = 1;
    if (g_NtReadVirtualMemory) {
        BYTE b = 0;
        SIZE_T got = 0;
        LONG st = g_NtReadVirtualMemory(GetCurrentProcess(), vh->lpData, &b, 1, &got);
        if (st == 0 && got == 1) g_cap_rvm_ok = 1;
    }
#if defined(__i386__) || defined(_M_IX86)
    g_cap_addr_ok = ((uintptr_t)vh->lpData < 0x7FFEFFFFu) && ((uintptr_t)vh < 0x7FFEFFFFu);
#else
    g_cap_addr_ok = 1;
#endif
    if (g_cap_tmp_file != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        DWORD to_wr = vh->dwBufferLength < 64 ? vh->dwBufferLength : 64;
        if (WriteFile(g_cap_tmp_file, vh->lpData, to_wr, &wr, NULL) && wr == to_wr)
            g_cap_write_ok = 1;
    }
    return TRUE;
}

static void test_avicap_guest_buf(void)
{
    HMODULE hm = LoadLibraryA("avicap32.dll");
    CHECK(hm != NULL, "LoadLibrary avicap32");
    if (!hm) return;
    typedef HWND (WINAPI *capCreateW_t)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
    capCreateW_t pCreate = (capCreateW_t)GetProcAddress(hm, "capCreateCaptureWindowW");
    CHECK(pCreate != NULL, "GetProcAddress capCreateCaptureWindowW");
    if (!pCreate) return;

    HWND hw = pCreate(L"CapH16", WS_POPUP, 0, 0, 64, 64, NULL, 0);
    CHECK(hw != NULL, "capCreateCaptureWindowW");
    if (!hw) return;

    char tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathA(sizeof(tmp_dir), tmp_dir);
    GetTempFileNameA(tmp_dir, "cap", 0, tmp_file);
    g_cap_tmp_file = CreateFileA(tmp_file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(g_cap_tmp_file != INVALID_HANDLE_VALUE, "CreateFile temp for avicap");

    const UINT WM_CAP_SET_CALLBACK_FRAME_T = WM_USER + 5;
    const UINT WM_CAP_DRIVER_CONNECT_T     = WM_USER + 10;
    const UINT WM_CAP_DRIVER_DISCONNECT_T  = WM_USER + 11;
    const UINT WM_CAP_GRAB_FRAME_T         = WM_USER + 60;

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_NtReadVirtualMemory = nt ? (pfn_NtReadVirtualMemory_t)GetProcAddress(nt, "NtReadVirtualMemory") : NULL;
    CHECK(g_NtReadVirtualMemory != NULL, "resolve NtReadVirtualMemory");

    LRESULT conn = SendMessageW(hw, WM_CAP_DRIVER_CONNECT_T, 0, 0);
    CHECK(conn == TRUE, "H16N-14 WM_CAP_DRIVER_CONNECT(0): %ld", (long)conn);
    if (conn == TRUE) {
        g_cap_ran = g_cap_vq_ok = g_cap_heap_ok = g_cap_rvm_ok = g_cap_write_ok = g_cap_addr_ok = 0;
        CHECK(SendMessageW(hw, WM_CAP_SET_CALLBACK_FRAME_T, 0, (LPARAM)cap_check_guest_mem_cb) == TRUE, "set frame cb");
        CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME_T, 0, 0) == TRUE, "WM_CAP_GRAB_FRAME");
        CHECK(g_cap_ran == 1 && g_cap_vq_ok == 1 && g_cap_heap_ok == 1 && g_cap_rvm_ok == 1 &&
              g_cap_write_ok == 1 && g_cap_addr_ok == 1,
              "H16N-14 avicap frame guest buf: ran=%d vq=%d heap=%d rvm=%d wr=%d addr=%d",
              (int)g_cap_ran, (int)g_cap_vq_ok, (int)g_cap_heap_ok, (int)g_cap_rvm_ok,
              (int)g_cap_write_ok, (int)g_cap_addr_ok);
        SendMessageW(hw, WM_CAP_DRIVER_DISCONNECT_T, 0, 0);
    }
    if (g_cap_tmp_file != INVALID_HANDLE_VALUE) { CloseHandle(g_cap_tmp_file); g_cap_tmp_file = INVALID_HANDLE_VALUE; }
    DestroyWindow(hw);
}

int main(int argc, char **argv)
{
    const char *only = (argc >= 3 && strcmp(argv[1], "--case") == 0) ? argv[2] : NULL;
    PVOID veh = AddVectoredExceptionHandler(1, h16_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: 0x%08lx", (unsigned long)hr);

    if (!only || strcmp(only, "ndr_mes") == 0)   test_ndr_mes_uaf();
    if (!only || strcmp(only, "ndr_post") == 0)  test_ndr_postio();
    if (!only || strcmp(only, "rtl_range") == 0) test_rtl_range_uaf();
    if (!only || strcmp(only, "dpa_dsa") == 0)   test_dpa_dsa();
    if (!only || strcmp(only, "memstream") == 0) test_memstream_postio();
    if (!only || strcmp(only, "fontsub") == 0)   test_fontsub_postio();
    if (!only || strcmp(only, "msdmo") == 0)     test_msdmo_postio();
    if (!only || strcmp(only, "printers") == 0)  test_printers_postio();
    if (!only || strcmp(only, "avicap") == 0)    test_avicap_guest_buf();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        printf("TEST_H16_HDLCB_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H16_HDLCB_1440 OK (%d checks)\n", g_checks);
    return 0;
}
