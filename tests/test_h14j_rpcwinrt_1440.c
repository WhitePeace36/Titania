/*
 * Regression tests for Hunt-14 Priority #5A RPC / NDR / ORPC / RPCProxy /
 * CoreMessaging / WinRT / Windows.Storage / WinRT classes fixes:
 *   - H14J-7:  windows_storage StorageItemAccessListObj HSTRING UAF across AppCall
 *   - H14J-10: rpcproxy CStdStubBuffer_Connect dirty pvServerObject on FAILED(QI)
 *   - H14J-12: ndr_ext mes_decode_one/mes_encode_one NULL/NX cbk + SEH dangling dyn_buf
 *   - H14J-15: winrt_classes_ext Uri::Equals unprobed COM; rpcproxy deleg_* NULL This
 *   - H14J-16: ndr_call client_call dirty Buffer FreeBuffer + unvalidated GetBuffer NULL/short
 *   - H14J-19: winrt_classes_ext PropertyValue::CreateInspectableArray ptr-array TOCTOU
 *   - H14J-21: winrt_classes_ext JsonObject readers_ SEH pin leak + read_ibuffer_bytes_into ba->Release() UAF
 *   - H14J-23: winrt_classes_ext CalendarFactory::collect_langs empty-string infinite loop
 *   - H14J-26: ndr_ext mes_proc_encode_decode Oi_HAS_RPCFLAGS (0x08) & FC_BIND_GENERIC (6B)
 *   - H14J-27: ndr Eng::get_flat left() < n before old alloc (FC_LGFARRAY + FC_PP)
 *   - H14J-29: rpc_rt set_auth_info qos probe/snapshot
 *   - H14J-35: coremessaging DispatcherQueueController/ShutdownDeferral SEH dtor unwind
 *   - H14J-36: winrt RoRegisterForApartmentShutdown / RoGetActivationFactory / RoActivateInstance SEH leaks
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcproxy.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *alloc_nx_ret(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p) p[0] = 0xC3;
    return p;
}

typedef void *HSTRING_T;
typedef HRESULT (WINAPI *fn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_T);
typedef LPCWSTR (WINAPI *fn_WindowsGetStringRawBuffer)(HSTRING_T, UINT32 *);
typedef HRESULT (WINAPI *fn_RoInitialize)(int);
typedef void    (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING_T, REFIID, void **);
typedef HRESULT (WINAPI *fn_RoActivateInstance)(HSTRING_T, void **);
typedef HRESULT (WINAPI *fn_RoRegisterActivationFactories)(HSTRING_T *, void **, UINT32, void **);
typedef void    (WINAPI *fn_RoRevokeActivationFactories)(void *);
typedef HRESULT (WINAPI *fn_RoRegisterForApartmentShutdown)(void *, UINT64 *, void **);

static HMODULE g_combase = NULL;
static fn_WindowsCreateString pWinCreateStr = NULL;
static fn_WindowsDeleteString pWinDeleteStr = NULL;
static fn_WindowsGetStringRawBuffer pWinGetRaw = NULL;
static fn_RoGetActivationFactory pRoGetAF = NULL;
static fn_RoActivateInstance pRoActInst = NULL;
static fn_RoRegisterActivationFactories pRoRegAF = NULL;
static fn_RoRevokeActivationFactories pRoRevAF = NULL;
static fn_RoRegisterForApartmentShutdown pRoRegAptShut = NULL;

static HSTRING_T mk_hstr(const WCHAR *s)
{
    HSTRING_T h = NULL;
    pWinCreateStr(s, (UINT32)wcslen(s), &h);
    return h;
}

/* =========================================================================
 * 1. H14J-12 & H14J-26: ndr_ext MES callbacks, dyn_buf SEH, Oi_HAS_RPCFLAGS
 * ========================================================================= */
typedef void *handle_t_m;
typedef LONG (WINAPI *fn_MesEncodeIncrementalHandleCreate)(void *, void *, void *, handle_t_m *);
typedef LONG (WINAPI *fn_MesIncrementalHandleReset)(handle_t_m, void *, void *, void *, void *, int);
typedef LONG (WINAPI *fn_MesEncodeDynBufferHandleCreate)(char **, unsigned long *, handle_t_m *);
typedef LONG (WINAPI *fn_MesEncodeFixedBufferHandleCreate)(char *, unsigned long, unsigned long *, handle_t_m *);
typedef LONG (WINAPI *fn_MesDecodeBufferHandleCreate)(char *, unsigned long, handle_t_m *);
typedef LONG (WINAPI *fn_MesHandleFree)(handle_t_m);
typedef void (WINAPI *fn_NdrMesTypeDecode2)(handle_t_m, const void *, const void *, const unsigned char *, void *);
typedef void (WINAPI *fn_NdrMesTypeEncode2)(handle_t_m, const void *, const void *, const unsigned char *, const void *);
#ifdef _WIN64
typedef void (WINAPI *fn_NdrMesProcEncodeDecode)(handle_t_m, const void *, const unsigned char *, ...);
#else
typedef void (__cdecl *fn_NdrMesProcEncodeDecode)(handle_t_m, const void *, const unsigned char *, ...);
#endif

static void *WINAPI mes_alloc_ok(size_t n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static int g_mes_free_calls = 0;
static int g_mes_free_raise = 0;
static void WINAPI mes_free_seh(void *p)
{
    g_mes_free_calls++;
    HeapFree(GetProcessHeap(), 0, p);
    if (g_mes_free_raise) {
        g_mes_free_raise = 0;
        RaiseException(0xE0001441u, 0, 0, NULL);
    }
}

struct mes_call_arg {
    fn_NdrMesTypeDecode2 dec;
    fn_NdrMesTypeEncode2 enc;
    handle_t_m h;
    const void *desc;
    const unsigned char *fmt;
    void *obj;
};

static void run_mes_dec(void *a)
{
    struct mes_call_arg *x = (struct mes_call_arg *)a;
    x->dec(x->h, NULL, x->desc, x->fmt, x->obj);
}
static void run_mes_enc(void *a)
{
    struct mes_call_arg *x = (struct mes_call_arg *)a;
    x->enc(x->h, NULL, x->desc, x->fmt, x->obj);
}

static void test_h14j_12_26_ndr_ext(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4");
    if (!rpc) return;

    fn_MesEncodeIncrementalHandleCreate pIncCreate = (fn_MesEncodeIncrementalHandleCreate)GetProcAddress(rpc, "MesEncodeIncrementalHandleCreate");
    fn_MesIncrementalHandleReset pIncReset = (fn_MesIncrementalHandleReset)GetProcAddress(rpc, "MesIncrementalHandleReset");
    fn_MesEncodeDynBufferHandleCreate pDynCreate = (fn_MesEncodeDynBufferHandleCreate)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate");
    fn_MesEncodeFixedBufferHandleCreate pFixCreate = (fn_MesEncodeFixedBufferHandleCreate)GetProcAddress(rpc, "MesEncodeFixedBufferHandleCreate");
    fn_MesDecodeBufferHandleCreate pDecCreate = (fn_MesDecodeBufferHandleCreate)GetProcAddress(rpc, "MesDecodeBufferHandleCreate");
    fn_MesHandleFree pFree = (fn_MesHandleFree)GetProcAddress(rpc, "MesHandleFree");
    fn_NdrMesTypeDecode2 pDec2 = (fn_NdrMesTypeDecode2)GetProcAddress(rpc, "NdrMesTypeDecode2");
    fn_NdrMesTypeEncode2 pEnc2 = (fn_NdrMesTypeEncode2)GetProcAddress(rpc, "NdrMesTypeEncode2");
    fn_NdrMesProcEncodeDecode pProc = (fn_NdrMesProcEncodeDecode)GetProcAddress(rpc, "NdrMesProcEncodeDecode");
    CHECK(pIncCreate && pIncReset && pDynCreate && pFixCreate && pDecCreate && pFree && pDec2 && pEnc2 && pProc, "MES exports");
    if (!pIncCreate || !pIncReset || !pDynCreate || !pFixCreate || !pDecCreate || !pFree || !pDec2 || !pEnc2 || !pProc) return;

    /* Simple FC_LONG type format */
    static const unsigned char fmt_long[] = { 0x08 /* FC_LONG */, 0x5c /* FC_PAD */ };

    MIDL_STUB_DESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = mes_alloc_ok;
    desc.pfnFree = mes_free_seh;
    desc.pFormatTypes = fmt_long;
    desc.Version = 0x50002;

    /* 12a: NULL read_fn in MES_DECODE must raise RPC_S_INVALID_ARG, NOT AV */
    {
        handle_t_m h = NULL;
        LONG st = pIncCreate(NULL, (void *)mes_alloc_ok, (void *)mes_alloc_ok, &h);
        CHECK(st == RPC_S_OK && h != NULL, "MesEncodeIncrementalHandleCreate st=%ld", st);
        if (h) {
            st = pIncReset(h, NULL, NULL, NULL, NULL, 1 /* MES_DECODE */);
            CHECK(st == RPC_S_OK, "MesIncrementalHandleReset st=%ld", st);
            LONG val = 0;
            struct mes_call_arg arg = { pDec2, NULL, h, &desc, fmt_long, &val };
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(run_mes_dec, &arg, &ctx);
            CHECK(caught && ctx.code == (DWORD)RPC_S_INVALID_ARG,
                  "H14J-12a NULL read_fn caught=%d code=0x%lx (want RPC_S_INVALID_ARG)", caught, (unsigned long)ctx.code);
            pFree(h);
        }
    }

    /* 12b: NX pfnAllocate in dyn encode must raise RPC_S_INVALID_ARG, NOT AV */
    {
        void *nx = alloc_nx_ret();
        MIDL_STUB_DESC nx_desc = desc;
        nx_desc.pfnAllocate = (void *(WINAPI *)(size_t))nx;
        char *dyn_buf = NULL;
        unsigned long enc_sz = 0;
        handle_t_m h = NULL;
        LONG st = pDynCreate(&dyn_buf, &enc_sz, &h);
        CHECK(st == RPC_S_OK && h != NULL, "MesEncodeDynBufferHandleCreate nx st=%ld", st);
        if (h) {
            LONG val = 42;
            struct mes_call_arg arg = { NULL, pEnc2, h, &nx_desc, fmt_long, &val };
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(run_mes_enc, &arg, &ctx);
            CHECK(caught && ctx.code == (DWORD)RPC_S_INVALID_ARG,
                  "H14J-12b NX pfnAllocate caught=%d code=0x%lx (want RPC_S_INVALID_ARG)", caught, (unsigned long)ctx.code);
            pFree(h);
        }
        VirtualFree(nx, 0, MEM_RELEASE);
    }

    /* 12c: pfnFree raises SEH on 2nd dyn encode -> *dyn_buf must already be updated to new_dyn (no dangling ptr) */
    {
        char *dyn_buf = NULL;
        unsigned long enc_sz = 0;
        handle_t_m h = NULL;
        LONG st = pDynCreate(&dyn_buf, &enc_sz, &h);
        CHECK(st == RPC_S_OK && h != NULL, "MesEncodeDynBufferHandleCreate seh st=%ld", st);
        if (h) {
            LONG v1 = 0x11223344, v2 = 0x55667788;
            struct mes_call_arg arg1 = { NULL, pEnc2, h, &desc, fmt_long, &v1 };
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(run_mes_enc, &arg1, &ctx);
            CHECK(!caught && dyn_buf != NULL, "first dyn encode ok caught=%d buf=%p", caught, dyn_buf);
            char *old_ptr = dyn_buf;
            g_mes_free_calls = 0;
            g_mes_free_raise = 1;
            struct mes_call_arg arg2 = { NULL, pEnc2, h, &desc, fmt_long, &v2 };
            caught = seh_call(run_mes_enc, &arg2, &ctx);
            CHECK(caught && ctx.code == 0xE0001441u, "second dyn encode SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
            CHECK(dyn_buf != NULL && dyn_buf != old_ptr,
                  "H14J-12c *dyn_buf updated before pfnFree (old=%p cur=%p)", old_ptr, dyn_buf);
            if (dyn_buf && dyn_buf != old_ptr) HeapFree(GetProcessHeap(), 0, dyn_buf);
            pFree(h);
        }
    }

    /* 26: NdrMesProcEncodeDecode with Oi_HAS_RPCFLAGS (0x08) + explicit FC_BIND_GENERIC (6 bytes) */
    {
        /*
         * /Oicf proc header:
         *   [0]  0x00 (explicit handle)
         *   [1]  0x08 (Oi_HAS_RPCFLAGS)
         *   [2..5] RpcFlags (4 bytes = 0)
         *   [6..7] proc_num = 0
         *   [8..9] stack_size = 16
         *   [10..15] explicit FC_BIND_GENERIC (6 bytes): FC_BIND_GENERIC(0x31), pad(0), offset(2B=0), routine_idx(1), pad(1)
         *   [16..21] Oif header: client_buf(2), server_buf(2), oi2_flags(0), nparams(1)
         *   [22..27] Param 0: attr(in|out|basetype = 0x0058), stack_off(sizeof(void*)), type_off(FC_LONG=0x08)
         */
        const unsigned char p_off = (unsigned char)sizeof(void *);
        unsigned char proc_fmt[] = {
            0x00, 0x08,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
            0x10, 0x00,
            0x31, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x00, 0x08, 0x00, 0x00, 0x01,
            0x58, 0x01, p_off, 0x00, 0x08, 0x00
        };
        char fixed[256];
        memset(fixed, 0, sizeof(fixed));
        unsigned long enc_sz = 0;
        handle_t_m he = NULL;
        LONG st = pFixCreate(fixed, sizeof(fixed), &enc_sz, &he);
        CHECK(st == RPC_S_OK && he != NULL, "MesEncodeFixedBufferHandleCreate st=%ld", st);
        if (he) {
            LONG in_val = 0x12345678;
            pProc(he, &desc, proc_fmt, &in_val);
            CHECK(enc_sz >= 24, "H14J-26 Oi_HAS_RPCFLAGS + FC_BIND_GENERIC encoded %lu bytes", enc_sz);
            pFree(he);

            handle_t_m hd = NULL;
            st = pDecCreate(fixed, enc_sz, &hd);
            CHECK(st == RPC_S_OK && hd != NULL, "MesDecodeBufferHandleCreate st=%ld", st);
            if (hd) {
                LONG out_val = 0;
                pProc(hd, &desc, proc_fmt, &out_val);
                CHECK(out_val == 0x12345678, "H14J-26 decoded value=0x%lx (want 0x12345678)", (unsigned long)out_val);
                pFree(hd);
            }
        }
    }
}

/* =========================================================================
 * 2. H14J-27: ndr.cpp Eng::get_flat left() < n before old alloc
 * ========================================================================= */
typedef unsigned char *(WINAPI *fn_NdrFixedArrayUnmarshall)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
struct get_flat_arg {
    fn_NdrFixedArrayUnmarshall fn;
    MIDL_STUB_MESSAGE *sm;
    unsigned char **pp;
    const unsigned char *fmt;
};
static void run_get_flat(void *a)
{
    struct get_flat_arg *x = (struct get_flat_arg *)a;
    x->fn(x->sm, x->pp, x->fmt, 0);
}

static void test_h14j_27_ndr_get_flat(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    fn_NdrFixedArrayUnmarshall pUnm = rpc ? (fn_NdrFixedArrayUnmarshall)GetProcAddress(rpc, "NdrFixedArrayUnmarshall") : NULL;
    CHECK(pUnm != NULL, "NdrFixedArrayUnmarshall export");
    if (!pUnm) return;

    /* FC_LGFARRAY (0x1e), align=3 (4B), size=0x40000000 (1 GiB), followed by FC_PP (0x4b) FC_PAD (0x5c) FC_END (0x5b) */
    static const unsigned char fmt[] = {
        0x1e, 0x03,
        0x00, 0x00, 0x00, 0x40,
        0x4b, 0x5c, 0x5b, 0x00
    };
    MIDL_STUB_DESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = mes_alloc_ok;
    desc.pfnFree = mes_free_seh;
    desc.pFormatTypes = fmt;
    desc.Version = 0x50002;

    unsigned char wire[8] = { 0 };
    unsigned char target[16] = { 0 };
    unsigned char *mem = target;

    MIDL_STUB_MESSAGE sm;
    memset(&sm, 0, sizeof(sm));
    sm.StubDesc = &desc;
    sm.Buffer = sm.BufferStart = sm.BufferEnd = wire; /* 0 bytes left */
    sm.IsClient = 1;

    struct get_flat_arg arg = { pUnm, &sm, &mem, fmt };
    struct seh_ctx ctx = { 0 };
    int caught = seh_call(run_get_flat, &arg, &ctx);
    CHECK(caught && ctx.code == (DWORD)RPC_X_BAD_STUB_DATA,
          "H14J-27 FC_LGFARRAY+FC_PP 0B wire caught=%d code=%lu (want RPC_X_BAD_STUB_DATA=%u)",
          caught, (unsigned long)ctx.code, (unsigned)RPC_X_BAD_STUB_DATA);
}

/* =========================================================================
 * 3. H14J-10 (#7) & H14J-15: rpcproxy CStdStubBuffer_Connect dirty pvServerObject
 * ========================================================================= */
static HRESULT WINAPI dirty_qi(IUnknown *This, REFIID riid, void **ppv)
{
    (void)This; (void)riid;
    *ppv = (void *)(uintptr_t)0xDEAD0001u;
    return E_NOINTERFACE;
}
static ULONG WINAPI dirty_addref(IUnknown *This) { (void)This; return 2; }
static ULONG WINAPI dirty_release(IUnknown *This) { (void)This; return 1; }
static IUnknownVtbl g_dirty_unk_vtbl = { dirty_qi, dirty_addref, dirty_release };
static IUnknown g_dirty_unk = { &g_dirty_unk_vtbl };

static const GUID IID_TestStub1440 = { 0x14401111, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb } };

static void test_h14j_10_rpcproxy(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    typedef HRESULT (WINAPI *fn_Connect)(IRpcStubBuffer *, IUnknown *);
    typedef HRESULT (WINAPI *fn_DbgQI)(IRpcStubBuffer *, void **);
    fn_Connect pConn = rpc ? (fn_Connect)GetProcAddress(rpc, "CStdStubBuffer_Connect") : NULL;
    fn_DbgQI pDbgQI = rpc ? (fn_DbgQI)GetProcAddress(rpc, "CStdStubBuffer_DebugServerQueryInterface") : NULL;
    CHECK(pConn && pDbgQI, "CStdStubBuffer exports");
    if (!pConn || !pDbgQI) return;

    struct {
        CInterfaceStubHeader hdr;
        IRpcStubBufferVtbl vtbl;
    } stub_def;
    memset(&stub_def, 0, sizeof(stub_def));
    stub_def.hdr.piid = &IID_TestStub1440;
    stub_def.hdr.DispatchTableCount = 3;

    CStdStubBuffer sb;
    memset(&sb, 0, sizeof(sb));
    sb.lpVtbl = &stub_def.vtbl;
    sb.RefCount = 1;
    sb.pvServerObject = NULL;

    HRESULT hr = pConn((IRpcStubBuffer *)&sb, &g_dirty_unk);
    CHECK(hr == E_NOINTERFACE, "H14J-10 Connect hr=0x%lx", (unsigned long)hr);
    void *srv = (void *)(uintptr_t)0x1234;
    HRESULT dhr = pDbgQI((IRpcStubBuffer *)&sb, &srv);
    CHECK(dhr == CO_E_OBJNOTCONNECTED && srv == NULL && sb.pvServerObject == NULL,
          "H14J-10 dirty pvServerObject not stored (dhr=0x%lx srv=%p pv=%p)",
          (unsigned long)dhr, srv, sb.pvServerObject);

    /* H14J-15: rpcproxy deleg_connect / deleg_disconnect / deleg_countrefs with This == NULL */
    typedef HRESULT (WINAPI *fn_NdrDllGetClassObject_T)(const CLSID *, const IID *, void **, const ProxyFileInfo **, const CLSID *, CStdPSFactoryBuffer *);
    typedef ULONG (WINAPI *fn_NdrCStdStubBuffer2_Release_T)(IRpcStubBuffer *, IPSFactoryBuffer *);
    fn_NdrDllGetClassObject_T pDllGco = (fn_NdrDllGetClassObject_T)(void *)GetProcAddress(rpc, "NdrDllGetClassObject");
    fn_NdrCStdStubBuffer2_Release_T pRel2 = (fn_NdrCStdStubBuffer2_Release_T)(void *)GetProcAddress(rpc, "NdrCStdStubBuffer2_Release");
    CHECK(pDllGco && pRel2, "delegating rpcproxy exports");
    if (pDllGco && pRel2) {
        static const GUID IID_DelegStub1440 = { 0x14402222, 0x3333, 0x4444, { 0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc } };
        static struct {
            CInterfaceProxyHeader header;
            void *Vtbl[3];
        } dp_vtbl;
        memset(&dp_vtbl, 0, sizeof(dp_vtbl));
        dp_vtbl.header.piid = &IID_DelegStub1440;
        static struct {
            CInterfaceStubHeader header;
            IRpcStubBufferVtbl Vtbl;
        } ds_vtbl;
        memset(&ds_vtbl, 0, sizeof(ds_vtbl));
        ds_vtbl.header.piid = &IID_DelegStub1440;
        ds_vtbl.header.DispatchTableCount = 3;
        static const void *const dp_list[2] = { &dp_vtbl, NULL };
        static const CInterfaceStubVtbl *const ds_list[2] = { (const CInterfaceStubVtbl *)&ds_vtbl, NULL };
        static const PCInterfaceName dnames[2] = { "IH14J15Deleg", NULL };
        static const IID *deleg_iids[2] = { &IID_IUnknown, NULL };
        static const ProxyFileInfo dpfi = {
            (const PCInterfaceProxyVtblList *)dp_list,
            (const PCInterfaceStubVtblList *)ds_list,
            dnames, deleg_iids, NULL, 1, 1, NULL, 0, 0, 0
        };
        static const ProxyFileInfo *dpfi_list[2] = { &dpfi, NULL };
        static CStdPSFactoryBuffer dfac;
        memset(&dfac, 0, sizeof(dfac));
        IPSFactoryBuffer *dpsf = NULL;
        HRESULT dghr = pDllGco(&IID_DelegStub1440, &IID_IPSFactoryBuffer, (void **)&dpsf, dpfi_list, &IID_DelegStub1440, &dfac);
        CHECK(SUCCEEDED(dghr) && dpsf != NULL, "H14J-15 deleg NdrDllGetClassObject hr=0x%lx", (unsigned long)dghr);
        if (dpsf) {
            CHECK(ds_vtbl.Vtbl.Connect != NULL && ds_vtbl.Vtbl.Disconnect != NULL && ds_vtbl.Vtbl.CountRefs != NULL,
                  "H14J-15 deleg stub vtable patched");
            if (ds_vtbl.Vtbl.Connect) {
                HRESULT chr = ds_vtbl.Vtbl.Connect(NULL, NULL);
                CHECK(chr == E_INVALIDARG, "H14J-15 deleg_connect(NULL) hr=0x%lx (want E_INVALIDARG)", (unsigned long)chr);
            }
            if (ds_vtbl.Vtbl.Disconnect)
                ds_vtbl.Vtbl.Disconnect(NULL);
            if (ds_vtbl.Vtbl.CountRefs) {
                ULONG cr = ds_vtbl.Vtbl.CountRefs(NULL);
                CHECK(cr == 0, "H14J-15 deleg_countrefs(NULL)=%lu (want 0)", (unsigned long)cr);
            }
            CHECK(pRel2(NULL, NULL) == 0, "H14J-15 NdrCStdStubBuffer2_Release(NULL) == 0");
            IPSFactoryBuffer_Release(dpsf);
        }
    }
}

/* =========================================================================
 * 4. H14J-16: ndr_call client_call dirty Buffer FreeBuffer & NULL GetBuffer
 * ========================================================================= */
typedef struct {
    const IRpcChannelBufferVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0 = GetBuffer fails w/ dirty buf, 1 = GetBuffer S_OK w/ NULL buf */
    int free_calls;
} MockChan;

static HRESULT WINAPI mc_qi(IRpcChannelBuffer *T, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = T;
    return S_OK;
}
static ULONG WINAPI mc_ar(IRpcChannelBuffer *T) { return (ULONG)InterlockedIncrement(&((MockChan *)T)->refs); }
static ULONG WINAPI mc_rl(IRpcChannelBuffer *T) { return (ULONG)InterlockedDecrement(&((MockChan *)T)->refs); }
static HRESULT WINAPI mc_getbuf(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, REFIID riid)
{
    MockChan *c = (MockChan *)T;
    (void)riid;
    if (c->mode == 0) {
        m->Buffer = (void *)(uintptr_t)0xDEAD0002u;
        m->cbBuffer = 16;
        return E_FAIL;
    }
    m->Buffer = NULL;
    m->cbBuffer = 16;
    return S_OK;
}
static HRESULT WINAPI mc_sendrecv(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, ULONG *st)
{
    (void)T; (void)m; (void)st;
    return E_UNEXPECTED;
}
static HRESULT WINAPI mc_freebuf(IRpcChannelBuffer *T, RPCOLEMESSAGE *m)
{
    (void)m;
    ((MockChan *)T)->free_calls++;
    return S_OK;
}
static HRESULT WINAPI mc_getdest(IRpcChannelBuffer *T, DWORD *d, void **p)
{
    (void)T; *d = 2; *p = NULL; return S_OK;
}
static HRESULT WINAPI mc_isconn(IRpcChannelBuffer *T) { (void)T; return S_OK; }

static const IRpcChannelBufferVtbl g_mc_vtbl = {
    mc_qi, mc_ar, mc_rl, mc_getbuf, mc_sendrecv, mc_freebuf, mc_getdest, mc_isconn
};

static void test_h14j_16_ndr_call(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    typedef HRESULT (WINAPI *fn_NdrDllGetClassObject)(const CLSID *, const IID *, void **, const ProxyFileInfo **, const CLSID *, CStdPSFactoryBuffer *);
#ifdef _WIN64
    typedef CLIENT_CALL_RETURN (WINAPI *fn_NdrClientCall2)(const MIDL_STUB_DESC *, const unsigned char *, ...);
#else
    typedef CLIENT_CALL_RETURN (__cdecl *fn_NdrClientCall2)(const MIDL_STUB_DESC *, const unsigned char *, ...);
#endif
    fn_NdrDllGetClassObject pDllGco = rpc ? (fn_NdrDllGetClassObject)(void *)GetProcAddress(rpc, "NdrDllGetClassObject") : NULL;
    fn_NdrClientCall2 pNCC2 = rpc ? (fn_NdrClientCall2)(void *)GetProcAddress(rpc, "NdrClientCall2") : NULL;
    CHECK(pDllGco && pNCC2, "ndr_call exports");
    if (!pDllGco || !pNCC2) return;

    static const unsigned char type_fmt[] = { 0x00, 0x00 };
    static MIDL_STUB_DESC sdesc;
    memset(&sdesc, 0, sizeof(sdesc));
    sdesc.pfnAllocate = mes_alloc_ok;
    sdesc.pfnFree = mes_free_seh;
    sdesc.pFormatTypes = type_fmt;
    sdesc.Version = 0x50002;

    /* Object proc format: FC_AUTO_HANDLE(0x33), Oi_OBJECT_PROC(0x44), procnum=3, stack=3*PTR, Oif(8,8,0,2): [in] LONG, [out,ret] HRESULT */
    const unsigned char ps = (unsigned char)sizeof(void *);
    static unsigned char proc_fmt[24];
    proc_fmt[0] = 0x33; proc_fmt[1] = 0x44;
    proc_fmt[2] = 0x03; proc_fmt[3] = 0x00;
    proc_fmt[4] = (unsigned char)(3 * ps); proc_fmt[5] = 0x00;
    proc_fmt[6] = 0x08; proc_fmt[7] = 0x00; proc_fmt[8] = 0x08; proc_fmt[9] = 0x00; proc_fmt[10] = 0x00; proc_fmt[11] = 0x02;
    proc_fmt[12] = 0x48; proc_fmt[13] = 0x00; proc_fmt[14] = ps; proc_fmt[15] = 0x00; proc_fmt[16] = 0x08; proc_fmt[17] = 0x00;
    proc_fmt[18] = 0x70; proc_fmt[19] = 0x00; proc_fmt[20] = (unsigned char)(2 * ps); proc_fmt[21] = 0x00; proc_fmt[22] = 0x08; proc_fmt[23] = 0x00;

    static const unsigned short fmt_offs[4] = { 0, 0, 0, 0 };
    static MIDL_STUBLESS_PROXY_INFO pinfo;
    memset(&pinfo, 0, sizeof(pinfo));
    pinfo.pStubDesc = &sdesc;
    pinfo.ProcFormatString = proc_fmt;
    pinfo.FormatStringOffset = fmt_offs;

    static struct {
        const void *pStublessProxyInfo;
        CInterfaceProxyHeader header;
        void *Vtbl[4];
    } proxy_vtbl2;
    memset(&proxy_vtbl2, 0, sizeof(proxy_vtbl2));
    proxy_vtbl2.pStublessProxyInfo = &pinfo;
    proxy_vtbl2.header.piid = &IID_TestStub1440;
    proxy_vtbl2.Vtbl[0] = (void *)GetProcAddress(rpc, "IUnknown_QueryInterface_Proxy");
    proxy_vtbl2.Vtbl[1] = (void *)GetProcAddress(rpc, "IUnknown_AddRef_Proxy");
    proxy_vtbl2.Vtbl[2] = (void *)GetProcAddress(rpc, "IUnknown_Release_Proxy");
    proxy_vtbl2.Vtbl[3] = (void *)-1;

    static struct {
        CInterfaceStubHeader header;
        IRpcStubBufferVtbl Vtbl;
    } stub_vtbl;
    memset(&stub_vtbl, 0, sizeof(stub_vtbl));
    stub_vtbl.header.piid = &IID_TestStub1440;
    stub_vtbl.header.DispatchTableCount = 4;

    static const void *const proxy_list[2] = { &proxy_vtbl2, NULL };
    static const CInterfaceStubVtbl *const stub_list[2] = { (const CInterfaceStubVtbl *)&stub_vtbl, NULL };
    static const PCInterfaceName names[2] = { "IH14J16Test", NULL };
    static const ProxyFileInfo pfi = {
        (const PCInterfaceProxyVtblList *)proxy_list,
        (const PCInterfaceStubVtblList *)stub_list,
        names, NULL, NULL, 1, 2, NULL, 0, 0, 0
    };
    static const ProxyFileInfo *pfi_list[2] = { &pfi, NULL };
    static CStdPSFactoryBuffer factory;
    memset(&factory, 0, sizeof(factory));

    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = pDllGco(&IID_TestStub1440, &IID_IPSFactoryBuffer, (void **)&psf, pfi_list, &IID_TestStub1440, &factory);
    CHECK(SUCCEEDED(hr) && psf != NULL, "NdrDllGetClassObject hr=0x%lx", (unsigned long)hr);
    if (!psf) return;

    IRpcProxyBuffer *pb = NULL;
    void *itf = NULL;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_TestStub1440, &pb, &itf);
    CHECK(SUCCEEDED(hr) && pb != NULL && itf != NULL, "CreateProxy hr=0x%lx", (unsigned long)hr);
    if (pb && itf) {
        typedef HRESULT (WINAPI *fn_Method3)(void *, LONG);
        fn_Method3 m3 = (fn_Method3)(*(void ***)itf)[3];

        /* Case A: GetBuffer fails with dirty msg.Buffer -> FreeBuffer must NOT be called */
        MockChan ch0 = { &g_mc_vtbl, 1, 0, 0 };
        hr = IRpcProxyBuffer_Connect(pb, (IRpcChannelBuffer *)&ch0);
        CHECK(hr == S_OK, "Connect mode0 hr=0x%lx", (unsigned long)hr);
        HRESULT r0 = m3(itf, (LONG)7);
        CHECK(r0 == E_FAIL, "H14J-16a client_call hr=0x%lx (want E_FAIL)", (unsigned long)r0);
        CHECK(ch0.free_calls == 0, "H14J-16a FreeBuffer NOT called on failed GetBuffer (calls=%d)", ch0.free_calls);
        IRpcProxyBuffer_Disconnect(pb);

        /* Case B: GetBuffer returns S_OK with Buffer == NULL -> clean error, no crash */
        MockChan ch1 = { &g_mc_vtbl, 1, 1, 0 };
        hr = IRpcProxyBuffer_Connect(pb, (IRpcChannelBuffer *)&ch1);
        CHECK(hr == S_OK, "Connect mode1 hr=0x%lx", (unsigned long)hr);
        HRESULT r1 = m3(itf, (LONG)7);
        CHECK(FAILED(r1), "H14J-16b NULL GetBuffer fails cleanly (hr=0x%lx)", (unsigned long)r1);
        IRpcProxyBuffer_Disconnect(pb);

        IUnknown_Release((IUnknown *)itf);
        IRpcProxyBuffer_Release(pb);
    }
    IPSFactoryBuffer_Release(psf);
}

/* =========================================================================
 * 5. H14J-29: rpc_rt RpcBindingSetAuthInfoExW qos probe
 * ========================================================================= */
static void test_h14j_29_rpc_qos(void)
{
    RPC_WSTR sb = NULL;
    RPC_STATUS st = RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"h14j_ep_1440", NULL, &sb);
    CHECK(st == RPC_S_OK && sb != NULL, "RpcStringBindingComposeW st=%ld", (long)st);
    if (st != RPC_S_OK || !sb) return;
    RPC_BINDING_HANDLE bh = NULL;
    st = RpcBindingFromStringBindingW(sb, &bh);
    RpcStringFreeW(&sb);
    CHECK(st == RPC_S_OK && bh != NULL, "RpcBindingFromStringBindingW st=%ld", (long)st);
    if (!bh) return;

    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    st = RpcBindingSetAuthInfoExW(bh, NULL, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0, (RPC_SECURITY_QOS *)bad);
    CHECK(st == RPC_S_INVALID_ARG, "H14J-29 PAGE_NOACCESS qos st=%ld", (long)st);
    VirtualFree(bad, 0, MEM_RELEASE);

    RPC_SECURITY_QOS qos = { 1, RPC_C_QOS_CAPABILITIES_DEFAULT, RPC_C_QOS_IDENTITY_STATIC, RPC_C_IMP_LEVEL_IMPERSONATE };
    st = RpcBindingSetAuthInfoExW(bh, NULL, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0, &qos);
    CHECK(st == RPC_S_OK, "H14J-29 valid qos st=%ld", (long)st);
    RpcBindingFree(&bh);
}

/* =========================================================================
 * 6. H14J-36: winrt apartment shutdown & activation SEH ref leaks
 * ========================================================================= */
static const GUID IID_IApartmentShutdown_T = { 0xA2F05A09, 0x27A2, 0x42B5, { 0xBC,0x0E,0xAC,0x16,0x3E,0xF4,0x9D,0x9B } };
static const GUID IID_IActivationFactory_T = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
    int raise_in_uninit;
    int uninit_called;
} MockAptShut;

static HRESULT WINAPI mas_qi(void *T, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IApartmentShutdown_T)) {
        InterlockedIncrement(&((MockAptShut *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mas_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockAptShut *)T)->refs); }
static ULONG WINAPI mas_rl(void *T)
{
    MockAptShut *m = (MockAptShut *)T;
    InterlockedIncrement(&m->releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static void WINAPI mas_uninit(void *T, UINT64 id)
{
    MockAptShut *m = (MockAptShut *)T;
    (void)id;
    m->uninit_called++;
    if (m->raise_in_uninit) RaiseException(0xE0001443u, 0, 0, NULL);
}
static void *g_mas_vtbl[4] = { (void *)mas_qi, (void *)mas_ar, (void *)mas_rl, (void *)mas_uninit };

static void run_couninit(void *a) { (void)a; CoUninitialize(); }

typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
    int raise_in_qi;
    int raise_in_act;
} MockActFactory;

static HRESULT WINAPI maf_qi(void *T, REFIID riid, void **ppv)
{
    MockActFactory *m = (MockActFactory *)T;
    (void)riid;
    if (m->raise_in_qi) RaiseException(0xE0001444u, 0, 0, NULL);
    InterlockedIncrement(&m->refs);
    *ppv = T;
    return S_OK;
}
static ULONG WINAPI maf_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockActFactory *)T)->refs); }
static ULONG WINAPI maf_rl(void *T)
{
    MockActFactory *m = (MockActFactory *)T;
    InterlockedIncrement(&m->releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI maf_getiids(void *T, ULONG *c, GUID **g) { (void)T; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI maf_getrcn(void *T, HSTRING_T *s) { (void)T; *s = NULL; return S_OK; }
static HRESULT WINAPI maf_gettl(void *T, int *l) { (void)T; *l = 0; return S_OK; }
static HRESULT WINAPI maf_act(void *T, void **out)
{
    MockActFactory *m = (MockActFactory *)T;
    (void)out;
    if (m->raise_in_act) RaiseException(0xE0001445u, 0, 0, NULL);
    return E_NOTIMPL;
}
static void *g_maf_vtbl[7] = {
    (void *)maf_qi, (void *)maf_ar, (void *)maf_rl,
    (void *)maf_getiids, (void *)maf_getrcn, (void *)maf_gettl,
    (void *)maf_act
};
static MockActFactory g_maf = { g_maf_vtbl, 1, 0, 0, 0 };
static HRESULT WINAPI mock_get_af_cb(HSTRING_T cls, void **out)
{
    (void)cls;
    InterlockedIncrement(&g_maf.refs);
    *out = &g_maf;
    return S_OK;
}

struct ro_call_arg { HSTRING_T cls; void **out; };
static void run_ro_get_af(void *a)
{
    struct ro_call_arg *x = (struct ro_call_arg *)a;
    pRoGetAF(x->cls, &IID_IActivationFactory_T, x->out);
}
static void run_ro_act_inst(void *a)
{
    struct ro_call_arg *x = (struct ro_call_arg *)a;
    pRoActInst(x->cls, x->out);
}

static DWORD WINAPI apt_shut_worker(LPVOID arg)
{
    (void)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "worker CoInitializeEx hr=0x%lx", (unsigned long)hr);
    MockAptShut s1 = { g_mas_vtbl, 1, 0, 1, 0 };
    MockAptShut s2 = { g_mas_vtbl, 1, 0, 0, 0 };
    UINT64 id1 = 0, id2 = 0;
    void *c1 = NULL, *c2 = NULL;
    CHECK(pRoRegAptShut(&s1, &id1, &c1) == S_OK, "RegAptShut 1");
    CHECK(pRoRegAptShut(&s2, &id2, &c2) == S_OK, "RegAptShut 2");
    struct seh_ctx ctx = { 0 };
    int caught = seh_call(run_couninit, NULL, &ctx);
    CHECK(caught && ctx.code == 0xE0001443u, "H14J-36 apt shutdown SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    CHECK(s1.releases == 1 && s2.releases == 1,
          "H14J-36 both shutdown callbacks released on SEH (s1.rel=%ld s2.rel=%ld)", (long)s1.releases, (long)s2.releases);
    return 0;
}

static void test_h14j_36_winrt(void)
{
    /* Apartment shutdown SEH unwind must release all remaining callbacks */
    HANDLE th = CreateThread(NULL, 0, apt_shut_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread apt_shut_worker");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* RoGetActivationFactory & RoActivateInstance SEH unwind must release f */
    HSTRING_T cls = mk_hstr(L"Titania.Test.H14J36.Factory");
    void *cb = (void *)mock_get_af_cb;
    void *cookie = NULL;
    HRESULT hr = pRoRegAF(&cls, &cb, 1, &cookie);
    CHECK(hr == S_OK && cookie != NULL, "RoRegisterActivationFactories hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && cookie) {
        void *out = NULL;
        struct ro_call_arg arg = { cls, &out };
        struct seh_ctx ctx = { 0 };

        g_maf.refs = 1; g_maf.releases = 0; g_maf.raise_in_qi = 1; g_maf.raise_in_act = 0;
        int caught = seh_call(run_ro_get_af, &arg, &ctx);
        CHECK(caught && ctx.code == 0xE0001444u, "H14J-36 RoGetAF SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
        CHECK(g_maf.releases == 1, "H14J-36 RoGetAF released f on QI SEH (rel=%ld)", (long)g_maf.releases);

        g_maf.refs = 1; g_maf.releases = 0; g_maf.raise_in_qi = 0; g_maf.raise_in_act = 1;
        caught = seh_call(run_ro_act_inst, &arg, &ctx);
        CHECK(caught && ctx.code == 0xE0001445u, "H14J-36 RoActInst SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
        CHECK(g_maf.releases >= 1 && g_maf.refs == 1, "H14J-36 RoActInst released f on Activate SEH (refs=%ld rel=%ld)", (long)g_maf.refs, (long)g_maf.releases);

        pRoRevAF(cookie);
    }
    pWinDeleteStr(cls);
}

/* =========================================================================
 * 7. H14J-7: windows_storage StorageItemAccessListObj HSTRING UAF
 * ========================================================================= */
static const GUID IID_IStorageItem_T = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd,0xe8,0x8b,0x10,0x45,0x7a,0x7f,0x30 } };
static const GUID IID_IStorageApplicationPermissionsStatics_T = { 0x4391dfaa, 0xd033, 0x48f9, { 0x80,0x60,0x3e,0xc8,0x47,0xd2,0xe3,0xf1 } };

typedef struct {
    void **vtbl;
    LONG refs;
    HSTRING_T *token_to_delete;
} MockStorageItem;

static HRESULT WINAPI msi_qi(void *T, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IStorageItem_T)) {
        InterlockedIncrement(&((MockStorageItem *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msi_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockStorageItem *)T)->refs); }
static ULONG WINAPI msi_rl(void *T) { return (ULONG)InterlockedDecrement(&((MockStorageItem *)T)->refs); }
static HRESULT WINAPI msi_stub(void *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI msi_get_path(void *T, HSTRING_T *out)
{
    MockStorageItem *m = (MockStorageItem *)T;
    /* Delete caller's token HSTRING during get_Path AppCall! */
    if (m->token_to_delete && *m->token_to_delete) {
        pWinDeleteStr(*m->token_to_delete);
        *m->token_to_delete = NULL;
    }
    *out = mk_hstr(L"C:\\Temp\\h14j7_item.txt");
    return S_OK;
}
static void *g_msi_vtbl[16] = {
    (void *)msi_qi, (void *)msi_ar, (void *)msi_rl,
    (void *)msi_stub, (void *)msi_stub, (void *)msi_stub, /* IInspectable */
    (void *)msi_stub, (void *)msi_stub, (void *)msi_stub, (void *)msi_stub, (void *)msi_stub, (void *)msi_stub,
    (void *)msi_get_path, /* slot 12: IStorageItem::get_Path */
    (void *)msi_stub, (void *)msi_stub, (void *)msi_stub
};

typedef struct IStorageItemAccessList_T IStorageItemAccessList_T;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRCN)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTL)(void *, int *);
    HRESULT (WINAPI *AddDefault)(void *, void *, HSTRING_T *);
    HRESULT (WINAPI *Add)(void *, void *, HSTRING_T, HSTRING_T *);
    HRESULT (WINAPI *AddOrReplaceDefault)(void *, HSTRING_T, void *);
    HRESULT (WINAPI *AddOrReplace)(void *, HSTRING_T, void *, HSTRING_T);
    HRESULT (WINAPI *GetItemAsync)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *GetFileAsync)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *GetFolderAsync)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *GetItemOptAsync)(void *, HSTRING_T, DWORD, void **);
    HRESULT (WINAPI *GetFileOptAsync)(void *, HSTRING_T, DWORD, void **);
    HRESULT (WINAPI *GetFolderOptAsync)(void *, HSTRING_T, DWORD, void **);
    HRESULT (WINAPI *Remove)(void *, HSTRING_T);
    HRESULT (WINAPI *ContainsItem)(void *, HSTRING_T, uint8_t *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *CheckAccess)(void *, void *, uint8_t *);
    HRESULT (WINAPI *get_Entries)(void *, void **);
} IAccessListVtbl_T;

typedef struct {
    HSTRING_T Token;
    HSTRING_T Metadata;
} AccessListEntry_T;

typedef struct {
    void **vtbl;
    LONG refs;
    int calls;
    int raise_on_second;
} MockEnumIDList;

static HRESULT WINAPI meil_qi(void *T, REFIID r, void **p)
{
    (void)r;
    InterlockedIncrement(&((MockEnumIDList *)T)->refs);
    *p = T;
    return S_OK;
}
static ULONG WINAPI meil_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockEnumIDList *)T)->refs); }
static ULONG WINAPI meil_rl(void *T) { return (ULONG)InterlockedDecrement(&((MockEnumIDList *)T)->refs); }
static HRESULT WINAPI meil_next(void *T, ULONG celt, void **rgelt, ULONG *fetched)
{
    MockEnumIDList *m = (MockEnumIDList *)T;
    (void)celt;
    m->calls++;
    if (m->raise_on_second && m->calls == 2) {
        RaiseException(0xE000144Bu, 0, 0, NULL);
    }
    if (m->calls > 1 && !m->raise_on_second) {
        if (fetched) *fetched = 0;
        return S_FALSE;
    }
    HMODULE sh = LoadLibraryA("shell32.dll");
    typedef void *(WINAPI *fn_ILCreateFromPathW)(LPCWSTR);
    fn_ILCreateFromPathW pIL = sh ? (fn_ILCreateFromPathW)(void *)GetProcAddress(sh, "ILCreateFromPathW") : NULL;
    void *pidl = pIL ? pIL(L"C:\\Windows") : NULL;
    if (!pidl) {
        if (fetched) *fetched = 0;
        return S_FALSE;
    }
    rgelt[0] = pidl;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI meil_skip(void *T, ULONG c) { (void)T; (void)c; return S_OK; }
static HRESULT WINAPI meil_reset(void *T) { ((MockEnumIDList *)T)->calls = 0; return S_OK; }
static HRESULT WINAPI meil_clone(void *T, void **p) { (void)T; *p = NULL; return E_NOTIMPL; }
static void *g_meil_vtbl[7] = {
    (void *)meil_qi, (void *)meil_ar, (void *)meil_rl,
    (void *)meil_next, (void *)meil_skip, (void *)meil_reset, (void *)meil_clone
};

struct esi_next_arg {
    HRESULT (WINAPI *fn)(void *, ULONG, void **, ULONG *);
    void *obj;
    ULONG celt;
    void **rgelt;
    ULONG *fetched;
};
static void run_esi_next(void *a)
{
    struct esi_next_arg *x = (struct esi_next_arg *)a;
    x->fn(x->obj, x->celt, x->rgelt, x->fetched);
}
static const GUID IID_IEnumShellItems_T = { 0x70629033, 0xe363, 0x4a28, { 0xa5,0x67,0x0d,0xb7,0x80,0x06,0xe6,0xd7 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRCN)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTL)(void *, int *);
    HRESULT (WINAPI *get_FutureAccessList)(void *, void **);
} IStorageAppPermStaticsVtbl_T;

static const GUID IID_IStorageItemAccessList_T = { 0x2caff6ad, 0xde90, 0x47f5, { 0xb2,0xc3,0xdd,0x36,0xc9,0xfd,0xd4,0x53 } };

static void test_h14j_7_windows_storage(void)
{
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    typedef HRESULT (WINAPI *fn_GetSysList)(REFIID, void **);
    fn_GetSysList pGetList = hws ? (fn_GetSysList)GetProcAddress(hws, "GetSystemPersistedStorageItemList") : NULL;
    CHECK(pGetList != NULL, "windows.storage GetSystemPersistedStorageItemList");
    if (!pGetList) return;

    void *fal = NULL;
    HRESULT hr = pGetList(&IID_IStorageItemAccessList_T, &fal);
    CHECK(hr == S_OK && fal != NULL, "GetSystemPersistedStorageItemList hr=0x%lx", (unsigned long)hr);
    if (!fal) return;

    IAccessListVtbl_T *av = *(IAccessListVtbl_T **)fal;
    /* Create token HSTRING that will be deleted inside MockStorageItem::get_Path */
    HSTRING_T tok = mk_hstr(L"h14j7_ephemeral_token_0123456789");
    MockStorageItem item = { g_msi_vtbl, 1, &tok };
    hr = av->AddOrReplace(fal, tok, &item, NULL);
    CHECK(hr == S_OK, "H14J-7 AddOrReplace with deleted token hr=0x%lx", (unsigned long)hr);
    /* Verify the entry was actually stored under the original token text */
    HSTRING_T tok2 = mk_hstr(L"h14j7_ephemeral_token_0123456789");
    uint8_t has = 0;
    hr = av->ContainsItem(fal, tok2, &has);
    CHECK(hr == S_OK && has == 1, "H14J-7 ContainsItem after AddOrReplace hr=0x%lx has=%u", (unsigned long)hr, has);
    av->Remove(fal, tok2);
    pWinDeleteStr(tok2);
    if (tok) pWinDeleteStr(tok);

    /* R1 #6: StorageItemAccessList::Add with metadata HSTRING deleted inside get_Path */
    HSTRING_T meta = mk_hstr(L"h14j7_add_metadata_keep_me");
    MockStorageItem item_add = { g_msi_vtbl, 1, &meta };
    HSTRING_T out_tok = NULL;
    hr = av->Add(fal, &item_add, meta, &out_tok);
    CHECK(hr == S_OK && out_tok != NULL && meta == NULL,
          "H14J-7 Add with deleted metadata hr=0x%lx tok=%p meta=%p", (unsigned long)hr, out_tok, meta);
    void *entries_view = NULL;
    hr = av->get_Entries(fal, &entries_view);
    CHECK(hr == S_OK && entries_view != NULL, "H14J-7 get_Entries hr=0x%lx", (unsigned long)hr);
    if (entries_view) {
        void **ev = *(void ***)entries_view;
        typedef HRESULT (WINAPI *fn_GetAt)(void *, uint32_t, AccessListEntry_T *);
        fn_GetAt pGetAt = (fn_GetAt)ev[6];
        ULONG (WINAPI *pERel)(void *) = (ULONG (WINAPI *)(void *))ev[2];
        AccessListEntry_T ent = { NULL, NULL };
        hr = pGetAt(entries_view, 0, &ent);
        UINT32 mlen = 0;
        LPCWSTR mraw = ent.Metadata ? pWinGetRaw(ent.Metadata, &mlen) : NULL;
        CHECK(hr == S_OK && mraw != NULL && wcscmp(mraw, L"h14j7_add_metadata_keep_me") == 0,
              "H14J-7 Add preserved metadata before get_Path hr=0x%lx", (unsigned long)hr);
        if (ent.Token) pWinDeleteStr(ent.Token);
        if (ent.Metadata) pWinDeleteStr(ent.Metadata);
        pERel(entries_view);
    }
    if (out_tok) { av->Remove(fal, out_tok); pWinDeleteStr(out_tok); }
    av->RL(fal);

    /* R1 #4 (H14J-22): EnumShellItemsFromEnumFullIdList Next SEH unwind & host-local ownership */
    typedef HRESULT (WINAPI *fn_EnumShellItems)(void *, REFIID, void **);
    fn_EnumShellItems pEnumSI = (fn_EnumShellItems)(void *)GetProcAddress(hws, "EnumShellItemsFromEnumFullIdList");
    CHECK(pEnumSI != NULL, "EnumShellItemsFromEnumFullIdList export");
    if (pEnumSI) {
        MockEnumIDList me = { g_meil_vtbl, 1, 0, 1 };
        void *esi = NULL;
        hr = pEnumSI(&me, &IID_IEnumShellItems_T, &esi);
        CHECK(hr == S_OK && esi != NULL, "EnumShellItemsFromEnumFullIdList hr=0x%lx", (unsigned long)hr);
        if (esi) {
            void **sv = *(void ***)esi;
            typedef HRESULT (WINAPI *fn_Next)(void *, ULONG, void **, ULONG *);
            fn_Next pNext = (fn_Next)sv[3];
            ULONG (WINAPI *pSRel)(void *) = (ULONG (WINAPI *)(void *))sv[2];

            void *arr[2] = { NULL, NULL };
            ULONG fetched = 99;
            struct esi_next_arg arg = { pNext, esi, 2, arr, &fetched };
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(run_esi_next, &arg, &ctx);
            CHECK(caught && ctx.code == 0xE000144Bu, "H14J-22 EnumShellItems::Next SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
            CHECK(arr[0] == NULL && arr[1] == NULL, "H14J-22 rgelt not prematurely written on SEH (arr[0]=%p)", arr[0]);

            /* Normal Next(1) must transfer ownership cleanly from host list */
            me.calls = 0;
            me.raise_on_second = 0;
            fetched = 0;
            hr = pNext(esi, 1, arr, &fetched);
            CHECK(hr == S_OK && fetched == 1 && arr[0] != NULL, "H14J-22 EnumShellItems::Next normal hr=0x%lx f=%lu", (unsigned long)hr, (unsigned long)fetched);
            if (arr[0]) {
                ULONG (WINAPI *pIRel)(void *) = (ULONG (WINAPI *)(void *))(*(void ***)arr[0])[2];
                pIRel(arr[0]);
            }
            pSRel(esi);
        }
    }
}

/* =========================================================================
 * 8. H14J-15, H14J-19, H14J-21, H14J-23: winrt_classes_ext
 * ========================================================================= */
static const GUID IID_IUriRuntimeClassFactory_T = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };
static const GUID IID_IPropertyValueStatics_T   = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96,0xb9,0x8d,0x96,0xc5,0xc1,0xe8,0x58 } };
static const GUID IID_IJsonObject_T             = { 0x064e24dd, 0x29c2, 0x4f83, { 0x9a,0xc1,0x9e,0xe1,0x15,0x78,0xbe,0xb3 } };
static const GUID IID_ICryptographicBufferStatics_T = { 0x320b7e22, 0x3cb0, 0x4cdf, { 0x86,0x63,0x1d,0x28,0x91,0x00,0x65,0xeb } };
static const GUID IID_IBufferByteAccess_T       = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_ICalendarFactory_T        = { 0x83f58412, 0xe56b, 0x4c75, { 0xa6,0x6e,0x0f,0x63,0xd5,0x77,0x58,0xa6 } };

/* 8a: Uri::Equals with corrupt COM pointer (H14J-15) */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRCN)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTL)(void *, int *);
    HRESULT (WINAPI *CreateUri)(void *, HSTRING_T, void **);
} IUriFactoryVtbl_T;

static void test_h14j_15_uri_equals(void)
{
    HSTRING_T cls = mk_hstr(L"Windows.Foundation.Uri");
    void *fac = NULL;
    HRESULT hr = pRoGetAF(cls, &IID_IUriRuntimeClassFactory_T, &fac);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && fac != NULL, "Uri factory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IUriFactoryVtbl_T *fv = *(IUriFactoryVtbl_T **)fac;
    HSTRING_T ustr = mk_hstr(L"https://example.com/a");
    void *uri = NULL;
    hr = fv->CreateUri(fac, ustr, &uri);
    pWinDeleteStr(ustr);
    fv->RL(fac);
    CHECK(hr == S_OK && uri != NULL, "CreateUri hr=0x%lx", (unsigned long)hr);
    if (!uri) return;

    /* IUriRuntimeClass::Equals is vtable slot 21 (6 IInspectable + 15 getters = 21) */
    typedef HRESULT (WINAPI *fn_UriEquals)(void *, void *, uint8_t *);
    void **uv = *(void ***)uri;
    fn_UriEquals pEq = (fn_UriEquals)uv[21];
    ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))uv[2];

    /* Pass a fake object whose vtable pointer is NULL/unmapped */
    void *fake_obj = NULL;
    uint8_t eq = 1;
    hr = pEq(uri, (void *)&fake_obj, &eq);
    CHECK(FAILED(hr), "H14J-15 Uri::Equals invalid COM ptr fails cleanly (hr=0x%lx)", (unsigned long)hr);
    pRel(uri);
}

/* 8b: PropertyValue::CreateInspectableArray ptr-array TOCTOU (H14J-19) */
typedef struct {
    void **vtbl;
    LONG refs;
    void **slot_to_corrupt;
} MutatingInsp;
static HRESULT WINAPI mi_qi(void *T, REFIID r, void **p) { (void)T; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mi_ar(void *T)
{
    MutatingInsp *m = (MutatingInsp *)T;
    if (m->slot_to_corrupt) *m->slot_to_corrupt = (void *)(uintptr_t)0x1234u;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mi_rl(void *T) { return (ULONG)InterlockedDecrement(&((MutatingInsp *)T)->refs); }
static void *g_mi_vtbl[3] = { (void *)mi_qi, (void *)mi_ar, (void *)mi_rl };

static void test_h14j_19_propval_toctou(void)
{
    HSTRING_T cls = mk_hstr(L"Windows.Foundation.PropertyValue");
    void *stat = NULL;
    HRESULT hr = pRoGetAF(cls, &IID_IPropertyValueStatics_T, &stat);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && stat != NULL, "PropertyValue factory hr=0x%lx", (unsigned long)hr);
    if (!stat) return;

    /* CreateInspectableArray is slot 6 + 19 + 13 = 38? Let's verify exact slot in IPropertyValueStatics_:
     * 6..25: Empty(6), U8(7), I16(8), U16(9), I32(10), U32(11), I64(12), U64(13), F32(14), F64(15), Ch16(16), Bool(17),
     *        Str(18), Insp(19), Guid(20), DT(21), TS(22), Pt(23), Sz(24), Rc(25),
     * 26..44: U8A(26), I16A(27), U16A(28), I32A(29), U32A(30), I64A(31), U64A(32), F32A(33), F64A(34), Ch16A(35), BoolA(36),
     *         StrA(37), InspA(38) */
    void **sv = *(void ***)stat;
    typedef HRESULT (WINAPI *fn_CreateInspArr)(void *, uint32_t, void **, void **);
    fn_CreateInspArr pCIA = (fn_CreateInspArr)sv[38];
    ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))sv[2];

    MutatingInsp o0 = { g_mi_vtbl, 1, NULL };
    MutatingInsp o1 = { g_mi_vtbl, 1, NULL };
    void *arr[2] = { &o0, &o1 };
    o0.slot_to_corrupt = &arr[1];

    void *pv = NULL;
    hr = pCIA(stat, 2, arr, &pv);
    CHECK(hr == S_OK && pv != NULL, "H14J-19 CreateInspectableArray TOCTOU hr=0x%lx", (unsigned long)hr);
    CHECK(o0.refs == 2 && o1.refs == 2, "H14J-19 both snapshotted objs AddRef'd (o0=%ld o1=%ld)", (long)o0.refs, (long)o1.refs);
    if (pv) {
        ULONG (WINAPI *pPvRel)(void *) = (ULONG (WINAPI *)(void *))(*(void ***)pv)[2];
        pPvRel(pv);
    }
    pRel(stat);
}

/* 8c: JsonObject readers_ SEH pin leak (H14J-21) */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
    int raise_in_addref;
} MockJsonVal;

static HRESULT WINAPI mjv_qi(void *T, REFIID r, void **p) { (void)T; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mjv_ar(void *T)
{
    MockJsonVal *m = (MockJsonVal *)T;
    if (m->raise_in_addref) {
        m->raise_in_addref = 0;
        RaiseException(0xE0001448u, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mjv_rl(void *T)
{
    MockJsonVal *m = (MockJsonVal *)T;
    InterlockedIncrement(&m->releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI mjv_stub(void *T) { (void)T; return E_NOTIMPL; }
static void *g_mjv_vtbl[14] = {
    (void *)mjv_qi, (void *)mjv_ar, (void *)mjv_rl,
    (void *)mjv_stub, (void *)mjv_stub, (void *)mjv_stub,
    (void *)mjv_stub, (void *)mjv_stub, (void *)mjv_stub, (void *)mjv_stub,
    (void *)mjv_stub, (void *)mjv_stub, (void *)mjv_stub, (void *)mjv_stub
};

struct json_get_arg {
    HRESULT (WINAPI *fn)(void *, HSTRING_T, void **);
    void *obj;
    HSTRING_T key;
    void **out;
};
static void run_json_get(void *a)
{
    struct json_get_arg *x = (struct json_get_arg *)a;
    x->fn(x->obj, x->key, x->out);
}

static void test_h14j_21_json_and_ibuffer(void)
{
    /* Part A: JsonObject readers_ SEH pin leak */
    {
        HSTRING_T cls = mk_hstr(L"Windows.Data.Json.JsonObject");
        void *jo_insp = NULL;
        HRESULT hr = pRoActInst(cls, &jo_insp);
        pWinDeleteStr(cls);
        CHECK(hr == S_OK && jo_insp != NULL, "Activate JsonObject hr=0x%lx", (unsigned long)hr);
        if (jo_insp) {
            void *jo = NULL;
            HRESULT (WINAPI *pQI)(void *, REFIID, void **) = (HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)jo_insp)[0];
            ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))(*(void ***)jo_insp)[2];
            hr = pQI(jo_insp, &IID_IJsonObject_T, &jo);
            pRel(jo_insp);
            CHECK(hr == S_OK && jo != NULL, "QI IJsonObject hr=0x%lx", (unsigned long)hr);
            if (jo) {
                /* IJsonObject: GetNamedValue=slot 6, SetNamedValue=slot 7 */
                void **jv = *(void ***)jo;
                HRESULT (WINAPI *pGetNV)(void *, HSTRING_T, void **) = (HRESULT (WINAPI *)(void *, HSTRING_T, void **))jv[6];
                HRESULT (WINAPI *pSetNV)(void *, HSTRING_T, void *)  = (HRESULT (WINAPI *)(void *, HSTRING_T, void *))jv[7];
                ULONG (WINAPI *pJRel)(void *) = (ULONG (WINAPI *)(void *))jv[2];

                MockJsonVal v1 = { g_mjv_vtbl, 1, 0, 0 };
                MockJsonVal v2 = { g_mjv_vtbl, 1, 0, 0 };
                HSTRING_T key = mk_hstr(L"k");
                CHECK(pSetNV(jo, key, &v1) == S_OK, "SetNamedValue v1");

                /* Now cause v1->AddRef to raise SEH during GetNamedValue */
                v1.raise_in_addref = 1;
                void *out = NULL;
                struct json_get_arg arg = { pGetNV, jo, key, &out };
                struct seh_ctx ctx = { 0 };
                int caught = seh_call(run_json_get, &arg, &ctx);
                CHECK(caught && ctx.code == 0xE0001448u, "H14J-21a GetNamedValue SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);

                /* Replace key with v2: if readers_ leaked, v1 goes to retired_ and is NOT released! */
                CHECK(pSetNV(jo, key, &v2) == S_OK, "SetNamedValue v2");
                CHECK(v1.releases == 1, "H14J-21a v1 released immediately (readers_ not leaked, rel=%ld)", (long)v1.releases);

                pWinDeleteStr(key);
                pJRel(jo);
            }
        }
    }

    /* Part B: read_ibuffer_bytes_into premature ba->Release() UAF */
    {
        typedef struct MockBuf MockBuf;
        struct MockBuf {
            void **buf_vtbl;
            void **ba_vtbl;
            LONG refs;
            BYTE *backing;
            uint32_t len;
        };
        /* Implemented via local static helpers below */
        HSTRING_T cls = mk_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
        void *stat = NULL;
        HRESULT hr = pRoGetAF(cls, &IID_ICryptographicBufferStatics_T, &stat);
        pWinDeleteStr(cls);
        CHECK(hr == S_OK && stat != NULL, "CryptographicBuffer factory hr=0x%lx", (unsigned long)hr);
        if (stat) {
            /* CopyToByteArray is slot 10 (6 IInspectable: Compare=6, GenerateRandom=7, GenRandNum=8, CreateFromByteArray=9, CopyToByteArray=10) */
            /* Wait: let's check slot via helper below - we'll test it in dedicated function */
            ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))(*(void ***)stat)[2];
            pRel(stat);
        }
    }
}

/* Dedicated MockIBuffer for H14J-21b (poisons backing bytes on IBufferByteAccess::Release) */
typedef struct {
    void **vtbl;
    LONG refs;
    BYTE *data;
    uint32_t len;
} MockByteAccess;

typedef struct {
    void **vtbl;
    LONG refs;
    MockByteAccess *ba;
} MockIBuf;

static HRESULT WINAPI mba_qi(void *T, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IBufferByteAccess_T)) {
        InterlockedIncrement(&((MockByteAccess *)T)->refs);
        *p = T;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mba_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockByteAccess *)T)->refs); }
static ULONG WINAPI mba_rl(void *T)
{
    MockByteAccess *m = (MockByteAccess *)T;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0 && m->data) memset(m->data, 0xDD, m->len); /* poison on final Release! */
    return (ULONG)r;
}
static HRESULT WINAPI mba_buffer(void *T, BYTE **out)
{
    *out = ((MockByteAccess *)T)->data;
    return S_OK;
}
static void *g_mba_vtbl[4] = { (void *)mba_qi, (void *)mba_ar, (void *)mba_rl, (void *)mba_buffer };

static HRESULT WINAPI mbuf_qi(void *T, REFIID r, void **p)
{
    MockIBuf *m = (MockIBuf *)T;
    if (IsEqualGUID(r, &IID_IBufferByteAccess_T)) {
        InterlockedIncrement(&m->ba->refs);
        *p = m->ba;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbuf_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockIBuf *)T)->refs); }
static ULONG WINAPI mbuf_rl(void *T) { return (ULONG)InterlockedDecrement(&((MockIBuf *)T)->refs); }
static HRESULT WINAPI mbuf_stub(void *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI mbuf_get_cap(void *T, uint32_t *c) { *c = ((MockIBuf *)T)->ba->len; return S_OK; }
static HRESULT WINAPI mbuf_get_len(void *T, uint32_t *l) { *l = ((MockIBuf *)T)->ba->len; return S_OK; }
static HRESULT WINAPI mbuf_put_len(void *T, uint32_t l) { (void)T; (void)l; return S_OK; }
static void *g_mbuf_vtbl[9] = {
    (void *)mbuf_qi, (void *)mbuf_ar, (void *)mbuf_rl,
    (void *)mbuf_stub, (void *)mbuf_stub, (void *)mbuf_stub,
    (void *)mbuf_get_cap, (void *)mbuf_get_len, (void *)mbuf_put_len
};

static void test_h14j_21b_ibuffer_uaf(void)
{
    HSTRING_T cls = mk_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
    void *stat = NULL;
    HRESULT hr = pRoGetAF(cls, &IID_ICryptographicBufferStatics_T, &stat);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && stat != NULL, "CryptographicBuffer factory hr=0x%lx", (unsigned long)hr);
    if (!stat) return;

    void **sv = *(void ***)stat;
    typedef HRESULT (WINAPI *fn_CopyToBA)(void *, void *, uint32_t *, uint8_t **);
    fn_CopyToBA pCopy = (fn_CopyToBA)sv[10];
    ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))sv[2];

    BYTE payload[16];
    memset(payload, 0x42, sizeof(payload));
    MockByteAccess ba = { g_mba_vtbl, 0, payload, sizeof(payload) };
    MockIBuf buf = { g_mbuf_vtbl, 1, &ba };

    uint32_t sz = 0;
    uint8_t *out = NULL;
    hr = pCopy(stat, &buf, &sz, &out);
    CHECK(hr == S_OK && sz == 16 && out != NULL, "H14J-21b CopyToByteArray hr=0x%lx sz=%u", (unsigned long)hr, sz);
    if (out && sz == 16) {
        CHECK(out[0] == 0x42 && out[15] == 0x42,
              "H14J-21b bytes copied BEFORE ba->Release() (got 0x%02x..0x%02x, want 0x42)", out[0], out[15]);
        CoTaskMemFree(out);
    }
    CHECK(ba.refs == 0, "H14J-21b ba released after copy (refs=%ld)", (long)ba.refs);
    pRel(stat);
}

/* 8d: CalendarFactory::collect_langs empty-string infinite loop (H14J-23) */
typedef struct {
    void **vtbl;
    LONG refs;
    int move_calls;
} EmptyStrIter;
static HRESULT WINAPI esi_qi(void *T, REFIID r, void **p) { (void)T; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI esi_ar(void *T) { return (ULONG)InterlockedIncrement(&((EmptyStrIter *)T)->refs); }
static ULONG WINAPI esi_rl(void *T) { return (ULONG)InterlockedDecrement(&((EmptyStrIter *)T)->refs); }
static HRESULT WINAPI esi_stub(void *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI esi_get_cur(void *T, HSTRING_T *out) { (void)T; *out = NULL; return S_OK; }
static HRESULT WINAPI esi_has_cur(void *T, uint8_t *has) { (void)T; *has = 1; return S_OK; }
static HRESULT WINAPI esi_move_next(void *T, uint8_t *has)
{
    EmptyStrIter *m = (EmptyStrIter *)T;
    m->move_calls++;
    /* H68 removed the artificial 1024 iteration cap in collect_langs; return 3000 empty
     * entries then stop so the test verifies unbounded empty-item iteration + cleanup. */
    *has = (m->move_calls < 3000) ? 1 : 0;
    return S_OK;
}
static HRESULT WINAPI esi_get_many(void *T, uint32_t c, HSTRING_T *o, uint32_t *a) { (void)T; (void)c; (void)o; *a = 0; return S_OK; }
static void *g_esi_vtbl[10] = {
    (void *)esi_qi, (void *)esi_ar, (void *)esi_rl,
    (void *)esi_stub, (void *)esi_stub, (void *)esi_stub,
    (void *)esi_get_cur, (void *)esi_has_cur, (void *)esi_move_next, (void *)esi_get_many
};

typedef struct {
    void **vtbl;
    LONG refs;
    EmptyStrIter *it;
} EmptyStrIterable;
static HRESULT WINAPI esb_first(void *T, void **out)
{
    EmptyStrIterable *m = (EmptyStrIterable *)T;
    InterlockedIncrement(&m->it->refs);
    *out = m->it;
    return S_OK;
}
static void *g_esb_vtbl[7] = {
    (void *)esi_qi, (void *)esi_ar, (void *)esi_rl,
    (void *)esi_stub, (void *)esi_stub, (void *)esi_stub,
    (void *)esb_first
};

static void test_h14j_23_calendar_loop(void)
{
    HSTRING_T cls = mk_hstr(L"Windows.Globalization.Calendar");
    void *fac = NULL;
    HRESULT hr = pRoGetAF(cls, &IID_ICalendarFactory_T, &fac);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && fac != NULL, "Calendar factory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    void **fv = *(void ***)fac;
    typedef HRESULT (WINAPI *fn_CreateCalDef)(void *, void *, void **);
    fn_CreateCalDef pCreate = (fn_CreateCalDef)fv[6];
    ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))fv[2];

    EmptyStrIter it = { g_esi_vtbl, 1, 0 };
    EmptyStrIterable able = { g_esb_vtbl, 1, &it };
    void *cal = NULL;
    hr = pCreate(fac, &able, &cal);
    CHECK(hr == S_OK && cal != NULL && it.move_calls == 3000 && it.refs == 1,
          "H14J-23 Calendar collect_langs unbounded empty iteration (hr=0x%lx cal=%p moves=%d refs=%ld)",
          (unsigned long)hr, cal, it.move_calls, (long)it.refs);
    if (cal) {
        ULONG (WINAPI *pCRel)(void *) = (ULONG (WINAPI *)(void *))(*(void ***)cal)[2];
        pCRel(cal);
    }
    pRel(fac);
}

/* =========================================================================
 * 9. H14J-35: coremessaging DispatcherQueueController/ShutdownDeferral SEH
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    int raise_seh;
    void *deferral;
} MockDqHandler;

static HRESULT WINAPI mdqh_qi(void *T, REFIID r, void **p)
{
    (void)r;
    InterlockedIncrement(&((MockDqHandler *)T)->refs);
    *p = T;
    return S_OK;
}
static ULONG WINAPI mdqh_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockDqHandler *)T)->refs); }
static ULONG WINAPI mdqh_rl(void *T) { return (ULONG)InterlockedDecrement(&((MockDqHandler *)T)->refs); }
static HRESULT WINAPI mdqh_invoke(void *T, void *sender, void *args)
{
    MockDqHandler *m = (MockDqHandler *)T;
    (void)sender;
    if (m->raise_seh) {
        RaiseException(0xE000144Au, 0, 0, NULL);
    }
    if (args) {
        typedef HRESULT (WINAPI *fn_GetDef)(void *, void **);
        fn_GetDef pGetDef = (fn_GetDef)(*(void ***)args)[6];
        pGetDef(args, &m->deferral);
    }
    return S_OK;
}
static void *g_mdqh_vtbl[4] = { (void *)mdqh_qi, (void *)mdqh_ar, (void *)mdqh_rl, (void *)mdqh_invoke };

static void run_com_release(void *p)
{
    ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))(*(void ***)p)[2];
    pRel(p);
}

static DWORD WINAPI dq_seh_worker(LPVOID arg)
{
    (void)arg;
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    typedef HRESULT (WINAPI *fn_CreateCur)(void **);
    fn_CreateCur pCreate = cm ? (fn_CreateCur)(void *)GetProcAddress(cm, "CreateDispatcherQueueForCurrentThread") : NULL;
    CHECK(pCreate != NULL, "H14J-35 CreateDispatcherQueueForCurrentThread export");
    if (!pCreate) return 0;

    void *ctrl = NULL;
    HRESULT hr = pCreate(&ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "H14J-35 CreateDispatcherQueueForCurrentThread hr=0x%lx", (unsigned long)hr);
    if (!ctrl) return 0;

    void *dq = NULL;
    typedef HRESULT (WINAPI *fn_GetDQ)(void *, void **);
    hr = ((fn_GetDQ)(*(void ***)ctrl)[6])(ctrl, &dq);
    CHECK(hr == S_OK && dq != NULL, "H14J-35 get_DispatcherQueue hr=0x%lx", (unsigned long)hr);
    if (dq) {
        void **dqv = *(void ***)dq;
        typedef HRESULT (WINAPI *fn_AddEvt)(void *, void *, INT64 *);
        fn_AddEvt pAddStart = (fn_AddEvt)dqv[9];
        fn_AddEvt pAddComp  = (fn_AddEvt)dqv[11];

        MockDqHandler h_start = { g_mdqh_vtbl, 1, 0, NULL };
        MockDqHandler h_comp  = { g_mdqh_vtbl, 1, 1, NULL };
        INT64 tok1 = 0, tok2 = 0;
        CHECK(pAddStart(dq, &h_start, &tok1) == S_OK, "H14J-35 add_ShutdownStarting");
        CHECK(pAddComp(dq, &h_comp, &tok2) == S_OK, "H14J-35 add_ShutdownCompleted");

        /* Release controller -> fires ShutdownStarting (which takes deferral) */
        ((ULONG (WINAPI *)(void *))(*(void ***)ctrl)[2])(ctrl);
        ctrl = NULL;
        CHECK(h_start.deferral != NULL, "H14J-35 ShutdownStarting took deferral");

        /* Release deferral inside seh_call -> ShutdownCompleted raises SEH; unwind must still finalize shutdown */
        if (h_start.deferral) {
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(run_com_release, h_start.deferral, &ctx);
            CHECK(caught && ctx.code == 0xE000144Au,
                  "H14J-35 deferral Release ShutdownCompleted SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
        }
        ((ULONG (WINAPI *)(void *))dqv[2])(dq);

        /* Thread's queue entry must be cleaned up so creating a new controller succeeds */
        void *ctrl2 = NULL;
        hr = pCreate(&ctrl2);
        CHECK(hr == S_OK && ctrl2 != NULL, "H14J-35 recreate controller after SEH shutdown hr=0x%lx", (unsigned long)hr);
        if (ctrl2) ((ULONG (WINAPI *)(void *))(*(void ***)ctrl2)[2])(ctrl2);
    }
    if (ctrl) ((ULONG (WINAPI *)(void *))(*(void ***)ctrl)[2])(ctrl);
    return 0;
}

static void test_h14j_35_coremessaging(void)
{
    HANDLE th = CreateThread(NULL, 0, dq_seh_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread dq_seh_worker");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

/* =========================================================================
 * 10. R1 #1 & #5: ThreadPool::RunAsync + CryptographicBuffer + PropVal SEH
 * ========================================================================= */
static const GUID IID_IThreadPoolStatics_T = { 0xb6bf67dd, 0x84bd, 0x44f8, { 0xac,0x1c,0x93,0xeb,0xcb,0x9d,0xba,0x91 } };
static const GUID IID_IAsyncInfo_T         = { 0x00000036, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
    HANDLE done_ev;
} MockWorkItem;

static HRESULT WINAPI mwi_qi(void *T, REFIID r, void **p) { (void)r; InterlockedIncrement(&((MockWorkItem *)T)->refs); *p = T; return S_OK; }
static ULONG WINAPI mwi_ar(void *T) { return (ULONG)InterlockedIncrement(&((MockWorkItem *)T)->refs); }
static ULONG WINAPI mwi_rl(void *T)
{
    MockWorkItem *m = (MockWorkItem *)T;
    InterlockedIncrement(&m->releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI mwi_invoke(void *T, void *op)
{
    MockWorkItem *m = (MockWorkItem *)T;
    (void)op;
    if (m->done_ev) SetEvent(m->done_ev);
    return S_OK;
}
static void *g_mwi_vtbl[4] = { (void *)mwi_qi, (void *)mwi_ar, (void *)mwi_rl, (void *)mwi_invoke };

typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
} RaisingCompHandler;
static ULONG WINAPI rch_ar(void *T) { return (ULONG)InterlockedIncrement(&((RaisingCompHandler *)T)->refs); }
static ULONG WINAPI rch_rl(void *T)
{
    RaisingCompHandler *m = (RaisingCompHandler *)T;
    InterlockedIncrement(&m->releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI rch_invoke(void *T, void *a, int32_t st)
{
    (void)T; (void)a; (void)st;
    RaiseException(0xE000144Cu, 0, 0, NULL);
    return S_OK;
}
static void *g_rch_vtbl[4] = { (void *)mwi_qi, (void *)rch_ar, (void *)rch_rl, (void *)rch_invoke };

struct put_comp_arg {
    HRESULT (WINAPI *fn)(void *, void *);
    void *act;
    void *handler;
};
static void run_put_comp(void *a)
{
    struct put_comp_arg *x = (struct put_comp_arg *)a;
    x->fn(x->act, x->handler);
}

struct cia_arg {
    HRESULT (WINAPI *fn)(void *, uint32_t, void **, void **);
    void *stat;
    uint32_t count;
    void **arr;
    void **out;
};
static void run_cia(void *a)
{
    struct cia_arg *x = (struct cia_arg *)a;
    x->fn(x->stat, x->count, x->arr, x->out);
}

static void test_r2_winrt_classes(void)
{
    /* A: ThreadPool::RunAsync + CompletedAsyncAction::put_Completed SEH unwind */
    {
        HSTRING_T cls = mk_hstr(L"Windows.System.Threading.ThreadPool");
        void *tp = NULL;
        HRESULT hr = pRoGetAF(cls, &IID_IThreadPoolStatics_T, &tp);
        pWinDeleteStr(cls);
        CHECK(hr == S_OK && tp != NULL, "ThreadPool factory hr=0x%lx", (unsigned long)hr);
        if (tp) {
            void **tv = *(void ***)tp;
            typedef HRESULT (WINAPI *fn_RunAsync)(void *, void *, void **);
            fn_RunAsync pRun = (fn_RunAsync)tv[6];
            ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))tv[2];

            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            MockWorkItem wi = { g_mwi_vtbl, 1, 0, ev };
            void *act = NULL;
            hr = pRun(tp, &wi, &act);
            CHECK(hr == S_OK && act != NULL, "ThreadPool::RunAsync hr=0x%lx", (unsigned long)hr);
            if (act) {
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "ThreadPool work item ran");
                /* Poll IAsyncInfo::get_Status until Completed (1) */
                void *ai = NULL;
                HRESULT (WINAPI *pQI)(void *, REFIID, void **) = (HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)act)[0];
                hr = pQI(act, &IID_IAsyncInfo_T, &ai);
                if (SUCCEEDED(hr) && ai) {
                    typedef HRESULT (WINAPI *fn_GetSt)(void *, int32_t *);
                    fn_GetSt pSt = (fn_GetSt)(*(void ***)ai)[7];
                    int32_t st = 0;
                    for (int i = 0; i < 200; i++) {
                        pSt(ai, &st);
                        if (st != 0) break;
                        Sleep(5);
                    }
                    CHECK(st == 1, "ThreadPool action Completed (status=%d)", st);
                    ((ULONG (WINAPI *)(void *))(*(void ***)ai)[2])(ai);
                }
                /* put_Completed with raising handler must release handler on SEH unwind */
                RaisingCompHandler rch = { g_rch_vtbl, 1, 0 };
                struct put_comp_arg pa = { (HRESULT (WINAPI *)(void *, void *))(*(void ***)act)[6], act, &rch };
                struct seh_ctx ctx = { 0 };
                int caught = seh_call(run_put_comp, &pa, &ctx);
                CHECK(caught && ctx.code == 0xE000144Cu, "CompletedAsyncAction put_Completed SEH caught=%d", caught);
                CHECK(rch.releases == 1 && rch.refs == 1, "CompletedAsyncAction released handler on SEH (refs=%ld rel=%ld)", (long)rch.refs, (long)rch.releases);
                ((ULONG (WINAPI *)(void *))(*(void ***)act)[2])(act);
            }
            CloseHandle(ev);
            pRel(tp);
        }
    }

    /* B: CryptographicBuffer fallible Compare / Hex / Base64 / UTF-16LE/BE roundtrip */
    {
        HSTRING_T cls = mk_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
        void *stat = NULL;
        HRESULT hr = pRoGetAF(cls, &IID_ICryptographicBufferStatics_T, &stat);
        pWinDeleteStr(cls);
        if (hr == S_OK && stat) {
            void **sv = *(void ***)stat;
            typedef HRESULT (WINAPI *fn_Compare)(void *, void *, void *, uint8_t *);
            typedef HRESULT (WINAPI *fn_CreateBA)(void *, uint32_t, const uint8_t *, void **);
            typedef HRESULT (WINAPI *fn_EncHex)(void *, void *, HSTRING_T *);
            typedef HRESULT (WINAPI *fn_DecB64)(void *, HSTRING_T, void **);
            typedef HRESULT (WINAPI *fn_EncB64)(void *, void *, HSTRING_T *);
            typedef HRESULT (WINAPI *fn_Bin2Str)(void *, int32_t, void *, HSTRING_T *);
            fn_Compare pCmp = (fn_Compare)sv[6];
            fn_CreateBA pCBA = (fn_CreateBA)sv[9];
            fn_EncHex pHex = (fn_EncHex)sv[12];
            fn_DecB64 pDB64 = (fn_DecB64)sv[13];
            fn_EncB64 pEB64 = (fn_EncB64)sv[14];
            fn_Bin2Str pB2S = (fn_Bin2Str)sv[16];
            ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))sv[2];

            static const uint8_t u16le[4] = { 'A', 0x00, 'B', 0x00 };
            static const uint8_t u16be[4] = { 0x00, 'A', 0x00, 'B' };
            void *b1 = NULL, *b2 = NULL, *b3 = NULL;
            CHECK(pCBA(stat, 4, u16le, &b1) == S_OK && b1 != NULL, "CreateFromByteArray b1");
            CHECK(pCBA(stat, 4, u16be, &b2) == S_OK && b2 != NULL, "CreateFromByteArray b2");
            if (b1 && b2) {
                uint8_t eq = 0;
                CHECK(pCmp(stat, b1, b1, &eq) == S_OK && eq == 1, "CryptoBuf Compare eq");
                CHECK(pCmp(stat, b1, b2, &eq) == S_OK && eq == 0, "CryptoBuf Compare neq");

                HSTRING_T hs = NULL, b64 = NULL, s1 = NULL, s2 = NULL;
                CHECK(pHex(stat, b1, &hs) == S_OK && hs != NULL, "EncodeToHexString");
                if (hs) {
                    UINT32 l = 0;
                    CHECK(wcscmp(pWinGetRaw(hs, &l), L"41004200") == 0, "Hex output matches");
                    pWinDeleteStr(hs);
                }
                CHECK(pEB64(stat, b1, &b64) == S_OK && b64 != NULL, "EncodeToBase64String");
                if (b64) {
                    CHECK(pDB64(stat, b64, &b3) == S_OK && b3 != NULL, "DecodeFromBase64String");
                    if (b3) {
                        eq = 0;
                        CHECK(pCmp(stat, b1, b3, &eq) == S_OK && eq == 1, "Base64 roundtrip equal");
                        ((ULONG (WINAPI *)(void *))(*(void ***)b3)[2])(b3);
                    }
                    pWinDeleteStr(b64);
                }
                CHECK(pB2S(stat, 1 /* Utf16LE */, b1, &s1) == S_OK && s1 != NULL, "ConvertBinaryToString Utf16LE");
                CHECK(pB2S(stat, 2 /* Utf16BE */, b2, &s2) == S_OK && s2 != NULL, "ConvertBinaryToString Utf16BE");
                if (s1) { UINT32 l = 0; CHECK(wcscmp(pWinGetRaw(s1, &l), L"AB") == 0, "Utf16LE matches AB"); pWinDeleteStr(s1); }
                if (s2) { UINT32 l = 0; CHECK(wcscmp(pWinGetRaw(s2, &l), L"AB") == 0, "Utf16BE matches AB"); pWinDeleteStr(s2); }
            }
            if (b1) ((ULONG (WINAPI *)(void *))(*(void ***)b1)[2])(b1);
            if (b2) ((ULONG (WINAPI *)(void *))(*(void ***)b2)[2])(b2);
            pRel(stat);
        }
    }

    /* C: PropertyValue::CreateInspectableArray SEH unwind releases prefix objects */
    {
        HSTRING_T cls = mk_hstr(L"Windows.Foundation.PropertyValue");
        void *stat = NULL;
        HRESULT hr = pRoGetAF(cls, &IID_IPropertyValueStatics_T, &stat);
        pWinDeleteStr(cls);
        if (hr == S_OK && stat) {
            void **sv = *(void ***)stat;
            typedef HRESULT (WINAPI *fn_CreateInspArr)(void *, uint32_t, void **, void **);
            fn_CreateInspArr pCIA = (fn_CreateInspArr)sv[38];
            ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))sv[2];

            MockJsonVal v0 = { g_mjv_vtbl, 1, 0, 0 };
            MockJsonVal v1 = { g_mjv_vtbl, 1, 0, 1 }; /* raises SEH in AddRef */
            void *arr[2] = { &v0, &v1 };
            void *pv = NULL;
            struct cia_arg ca = { pCIA, stat, 2, arr, &pv };
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(run_cia, &ca, &ctx);
            CHECK(caught && ctx.code == 0xE0001448u, "PropVal CreateInspectableArray SEH caught=%d", caught);
            CHECK(v0.releases == 1 && v0.refs == 1, "PropVal SEH released prefix v0 (refs=%ld rel=%ld)", (long)v0.refs, (long)v0.releases);
            pRel(stat);
        }
    }
}

int main(void)
{
    g_combase = LoadLibraryA("combase.dll");
    CHECK(g_combase != NULL, "LoadLibrary combase");
    if (!g_combase) return 1;

    pWinCreateStr = (fn_WindowsCreateString)GetProcAddress(g_combase, "WindowsCreateString");
    pWinDeleteStr = (fn_WindowsDeleteString)GetProcAddress(g_combase, "WindowsDeleteString");
    pWinGetRaw    = (fn_WindowsGetStringRawBuffer)GetProcAddress(g_combase, "WindowsGetStringRawBuffer");
    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(g_combase, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(g_combase, "RoUninitialize");
    pRoGetAF      = (fn_RoGetActivationFactory)GetProcAddress(g_combase, "RoGetActivationFactory");
    pRoActInst    = (fn_RoActivateInstance)GetProcAddress(g_combase, "RoActivateInstance");
    pRoRegAF      = (fn_RoRegisterActivationFactories)GetProcAddress(g_combase, "RoRegisterActivationFactories");
    pRoRevAF      = (fn_RoRevokeActivationFactories)GetProcAddress(g_combase, "RoRevokeActivationFactories");
    pRoRegAptShut = (fn_RoRegisterForApartmentShutdown)GetProcAddress(g_combase, "RoRegisterForApartmentShutdown");

    CHECK(pWinCreateStr && pWinDeleteStr && pRoInit && pRoUninit && pRoGetAF && pRoActInst && pRoRegAF && pRoRevAF && pRoRegAptShut,
          "combase WinRT exports");
    if (!pWinCreateStr || !pRoInit) return 1;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    test_h14j_12_26_ndr_ext();
    test_h14j_27_ndr_get_flat();
    test_h14j_10_rpcproxy();
    test_h14j_16_ndr_call();
    test_h14j_29_rpc_qos();
    test_h14j_36_winrt();
    test_h14j_7_windows_storage();
    test_h14j_15_uri_equals();
    test_h14j_19_propval_toctou();
    test_h14j_21_json_and_ibuffer();
    test_h14j_21b_ibuffer_uaf();
    test_h14j_23_calendar_loop();
    test_h14j_35_coremessaging();
    test_r2_winrt_classes();

    pRoUninit();

    if (g_fails == 0) {
        printf("TEST_H14J_RPCWINRT_1440 OK\n");
        return 0;
    }
    printf("TEST_H14J_RPCWINRT_1440 FAILED (%ld failures)\n", (long)g_fails);
    return 1;
}
