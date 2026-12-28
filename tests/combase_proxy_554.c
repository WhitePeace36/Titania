/*
 * Topic 554 — combase.dll Wave CB-1 (73 exports) comprehensive test:
 *  1. Export resolution for all 73 CB-1 exports on combase.dll and the 5 shared exports
 *     on BOTH combase.dll and ole32.dll.
 *  2. Real end-to-end ObjectStublessClient3..32 dispatch (all 30 slots!) via
 *     NdrOleDllGetClassObject -> IPSFactoryBuffer::CreateProxy -> IRpcProxyBuffer::Connect
 *     -> loopback IRpcChannelBuffer -> NDR /Oicf marshaling & unmarshaling, verifying
 *     exact ProcNum (3..32), parameter values, HRESULT, and 0 ESP drift on i386.
 *  3. Real end-to-end NdrProxyForwardingFunction3..32 dispatch (all 30 slots!) through a
 *     delegating proxy whose base proxy is registered via CoRegisterClassObject +
 *     CoRegisterPSClsid, verifying exact slot forwarding, argument/return preservation,
 *     0 ESP drift on i386, and RPC_S_CANNOT_SUPPORT when no base proxy is connected.
 *  4. MIDL proxy/stub extensions: NdrExtStubInitialize, NdrOleDllGetClassObject,
 *     NdrOleInitializeExtension, NdrpFindInterface (both linear and pIIDLookupRtn paths,
 *     plus invalid-pointer safety).
 *  5. Win64 HSTRING user marshaling: HSTRING_UserSize64, HSTRING_UserMarshal64,
 *     HSTRING_UserUnmarshal64, HSTRING_UserFree64 (remote & inproc round-trips, empty
 *     HSTRING, unaligned start offset, truncated USER_MARSHAL_CB_, invalid tag, inproc tag
 *     smuggling under remote ctx, oversized length, size overflow, NULL/bad pointer safety).
 *  6. 5 shared combase ∩ ole32 exports tested through BOTH combase.dll and ole32.dll:
 *     CoQueryAuthenticationServices, CoUnloadingWOW, EnableHookObject, GetHookInterface,
 *     UpdateDCOMSettings.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcndr.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
static void *g_unmapped = NULL;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

static volatile DWORD g_raised = 0;
static volatile int g_expecting = 0;

static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_expecting) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}

#define EXPECT_RAISE(code, stmt, msg) do { \
    g_raised = 0; g_expecting = 1; stmt; g_expecting = 0; \
    CHECK(g_raised == (DWORD)(code), msg); \
} while (0)

#ifdef __i386__
static uintptr_t g_esp_mark = 0;
static inline uintptr_t read_esp(void)
{
    uintptr_t sp;
    __asm__ volatile("movl %%esp, %0" : "=r"(sp));
    return sp;
}
#define ESP_BEGIN() (g_esp_mark = read_esp())
#define ESP_CHECK(msg) do { uintptr_t _sp1 = read_esp(); CHECK(g_esp_mark == _sp1, msg); } while (0)
#else
#define ESP_BEGIN() ((void)0)
#define ESP_CHECK(msg) ((void)0)
#endif

/* ================================================================== Custom GUIDs */

static const GUID IID_TestStubless =
    { 0x55400001, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x01 } };
static const GUID CLSID_TestStublessPS =
    { 0x55400002, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x02 } };
static const GUID IID_TestBase =
    { 0x55400003, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x03 } };
static const GUID CLSID_TestBasePS =
    { 0x55400004, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x04 } };
static const GUID IID_TestDerived =
    { 0x55400005, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x05 } };
static const GUID CLSID_TestDerivedPS =
    { 0x55400006, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x06 } };
static const GUID IID_TestMissing =
    { 0x55400099, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x99 } };
static const GUID IID_IHookOleObject_Local =
    { 0x00000143, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IPSFactoryBuffer_Local =
    { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };

/* ================================================================== Minimal MIDL/Proxy Structs */

typedef struct {
    const GUID *piid;
    const void *pServerInfo;
    ULONG DispatchTableCount;
    const void *const *pDispatchTable;
} TestStubHeader;

typedef struct {
    TestStubHeader header;
    void *Vtbl[10];
} TestStubVtbl;

typedef int (WINAPI *TestIIDLookupFn)(const GUID *, int *);

typedef struct {
    void *const *pProxyVtblList;
    TestStubVtbl *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    TestIIDLookupFn pIIDLookupRtn;
    USHORT TableSize;
    USHORT TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
} TestProxyFileInfo;

typedef struct {
    const void *lpVtbl;
    LONG RefCount;
    const TestProxyFileInfo **pProxyFileList;
    LONG Filler1;
} TestPSFactoryBuf;

typedef struct {
    const MIDL_STUB_DESC *pStubDesc;
    const unsigned char *ProcFormatString;
    const unsigned short *FormatStringOffset;
    void *pTransferSyntax;
    ULONG_PTR nCount;
    void *pSyntaxInfo;
} TestStublessProxyInfo;

typedef struct {
    const TestStublessProxyInfo *pStublessProxyInfo;
    const GUID *piid;
    void *Vtbl[33]; /* slots 0..32 */
} TestProxyVtbl;

/* ================================================================== Loopback IRpcChannelBuffer */

typedef struct {
    IRpcChannelBuffer iface;
    LONG refs;
    ULONG last_procnum;
    LONG last_arg_in;
    DWORD dest_ctx;
    __attribute__((aligned(8))) unsigned char reply_buf[64];
    __attribute__((aligned(8))) unsigned char req_buf[64];
} LoopbackChannel;

static HRESULT WINAPI lb_qi(IRpcChannelBuffer *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcChannelBuffer)) {
        *ppv = This;
        IRpcChannelBuffer_AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lb_addref(IRpcChannelBuffer *This)
{
    return (ULONG)InterlockedIncrement(&((LoopbackChannel *)This)->refs);
}
static ULONG WINAPI lb_release(IRpcChannelBuffer *This)
{
    return (ULONG)InterlockedDecrement(&((LoopbackChannel *)This)->refs);
}
static HRESULT WINAPI lb_getbuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg, REFIID riid)
{
    LoopbackChannel *c = (LoopbackChannel *)This;
    (void)riid;
    if (!msg || msg->cbBuffer > sizeof(c->req_buf)) return E_OUTOFMEMORY;
    memset(c->req_buf, 0, sizeof(c->req_buf));
    msg->Buffer = c->req_buf;
    return S_OK;
}
static HRESULT WINAPI lb_sendrecv(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg, ULONG *status)
{
    LoopbackChannel *c = (LoopbackChannel *)This;
    if (status) *status = 0;
    if (!msg || !msg->Buffer || msg->cbBuffer < 4) return E_FAIL;
    c->last_procnum = msg->iMethod;
    LONG arg_in = 0;
    memcpy(&arg_in, msg->Buffer, 4);
    c->last_arg_in = arg_in;

    LONG out_val = arg_in * 7 + (LONG)msg->iMethod;
    HRESULT hr_ret = (msg->iMethod == 32) ? S_FALSE : S_OK;
    memcpy(c->reply_buf + 0, &out_val, 4);
    memcpy(c->reply_buf + 4, &hr_ret, 4);
    msg->Buffer = c->reply_buf;
    msg->cbBuffer = 8;
    return S_OK;
}
static HRESULT WINAPI lb_freebuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg)
{
    (void)This;
    if (msg) { msg->Buffer = NULL; msg->cbBuffer = 0; }
    return S_OK;
}
static HRESULT WINAPI lb_getdestctx(IRpcChannelBuffer *This, DWORD *pdwDestContext, void **ppvDestContext)
{
    LoopbackChannel *c = (LoopbackChannel *)This;
    if (pdwDestContext) *pdwDestContext = c->dest_ctx;
    if (ppvDestContext) *ppvDestContext = (void *)(uintptr_t)0x5540;
    return S_OK;
}
static HRESULT WINAPI lb_isconnected(IRpcChannelBuffer *This)
{
    (void)This;
    return S_OK;
}

static IRpcChannelBufferVtbl g_lb_vtbl = {
    lb_qi, lb_addref, lb_release, lb_getbuf, lb_sendrecv, lb_freebuf, lb_getdestctx, lb_isconnected
};

/* ================================================================== Base Object for Forwarding Tests */

typedef struct {
    const void *const *lpVtbl;
    LONG refs;
    LONG last_slot;
    LONG last_a;
    LONG last_b;
} BaseTargetObj;

static HRESULT WINAPI base_qi(BaseTargetObj *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_TestBase)) {
        *ppv = This;
        InterlockedIncrement(&This->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI base_addref(BaseTargetObj *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG WINAPI base_release(BaseTargetObj *This) { return (ULONG)InterlockedDecrement(&This->refs); }

#define DEF_BASE_SLOT(n) \
    static HRESULT WINAPI base_slot_##n(BaseTargetObj *This, LONG a, LONG b, LONG *out) { \
        This->last_slot = (n); \
        This->last_a = a; \
        This->last_b = b; \
        if (out) *out = a * 100 + b + (n); \
        return S_OK; \
    }

DEF_BASE_SLOT(3)  DEF_BASE_SLOT(4)  DEF_BASE_SLOT(5)  DEF_BASE_SLOT(6)  DEF_BASE_SLOT(7)
DEF_BASE_SLOT(8)  DEF_BASE_SLOT(9)  DEF_BASE_SLOT(10) DEF_BASE_SLOT(11) DEF_BASE_SLOT(12)
DEF_BASE_SLOT(13) DEF_BASE_SLOT(14) DEF_BASE_SLOT(15) DEF_BASE_SLOT(16) DEF_BASE_SLOT(17)
DEF_BASE_SLOT(18) DEF_BASE_SLOT(19) DEF_BASE_SLOT(20) DEF_BASE_SLOT(21) DEF_BASE_SLOT(22)
DEF_BASE_SLOT(23) DEF_BASE_SLOT(24) DEF_BASE_SLOT(25) DEF_BASE_SLOT(26) DEF_BASE_SLOT(27)
DEF_BASE_SLOT(28) DEF_BASE_SLOT(29) DEF_BASE_SLOT(30) DEF_BASE_SLOT(31) DEF_BASE_SLOT(32)

static const void *const g_base_obj_vtbl[33] = {
    (const void *)base_qi, (const void *)base_addref, (const void *)base_release,
    (const void *)base_slot_3,  (const void *)base_slot_4,  (const void *)base_slot_5,
    (const void *)base_slot_6,  (const void *)base_slot_7,  (const void *)base_slot_8,
    (const void *)base_slot_9,  (const void *)base_slot_10, (const void *)base_slot_11,
    (const void *)base_slot_12, (const void *)base_slot_13, (const void *)base_slot_14,
    (const void *)base_slot_15, (const void *)base_slot_16, (const void *)base_slot_17,
    (const void *)base_slot_18, (const void *)base_slot_19, (const void *)base_slot_20,
    (const void *)base_slot_21, (const void *)base_slot_22, (const void *)base_slot_23,
    (const void *)base_slot_24, (const void *)base_slot_25, (const void *)base_slot_26,
    (const void *)base_slot_27, (const void *)base_slot_28, (const void *)base_slot_29,
    (const void *)base_slot_30, (const void *)base_slot_31, (const void *)base_slot_32,
};

static BaseTargetObj g_base_obj = { g_base_obj_vtbl, 1, 0, 0, 0 };

/* Minimal dummy IRpcProxyBuffer for the base proxy */
typedef struct {
    IRpcProxyBuffer iface;
    LONG refs;
} DummyBaseProxyBuf;

static HRESULT WINAPI dbp_qi(IRpcProxyBuffer *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcProxyBuffer)) {
        *ppv = This;
        InterlockedIncrement(&((DummyBaseProxyBuf *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dbp_addref(IRpcProxyBuffer *This) { return (ULONG)InterlockedIncrement(&((DummyBaseProxyBuf *)This)->refs); }
static ULONG WINAPI dbp_release(IRpcProxyBuffer *This) { return (ULONG)InterlockedDecrement(&((DummyBaseProxyBuf *)This)->refs); }
static HRESULT WINAPI dbp_connect(IRpcProxyBuffer *This, IRpcChannelBuffer *ch) { (void)This; (void)ch; return S_OK; }
static void WINAPI dbp_disconnect(IRpcProxyBuffer *This) { (void)This; }
static IRpcProxyBufferVtbl g_dbp_vtbl = { dbp_qi, dbp_addref, dbp_release, dbp_connect, dbp_disconnect };
static DummyBaseProxyBuf g_dummy_base_proxy_buf = { { &g_dbp_vtbl }, 1 };

/* Custom IPSFactoryBuffer for IID_TestBase */
typedef struct {
    IPSFactoryBuffer iface;
    LONG refs;
} BasePSFactory;

static HRESULT WINAPI bpsf_qi(IPSFactoryBuffer *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPSFactoryBuffer_Local)) {
        *ppv = This;
        InterlockedIncrement(&((BasePSFactory *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bpsf_addref(IPSFactoryBuffer *This) { return (ULONG)InterlockedIncrement(&((BasePSFactory *)This)->refs); }
static ULONG WINAPI bpsf_release(IPSFactoryBuffer *This) { return (ULONG)InterlockedDecrement(&((BasePSFactory *)This)->refs); }
static HRESULT WINAPI bpsf_create_proxy(IPSFactoryBuffer *This, IUnknown *outer, REFIID riid, IRpcProxyBuffer **ppProxy, void **ppv)
{
    (void)This; (void)outer;
    if (!IsEqualIID(riid, &IID_TestBase)) return E_NOINTERFACE;
    *ppProxy = &g_dummy_base_proxy_buf.iface;
    IRpcProxyBuffer_AddRef(*ppProxy);
    *ppv = &g_base_obj;
    base_addref(&g_base_obj);
    return S_OK;
}
static HRESULT WINAPI bpsf_create_stub(IPSFactoryBuffer *This, REFIID riid, IUnknown *server, IRpcStubBuffer **ppStub)
{
    (void)This; (void)riid; (void)server; (void)ppStub;
    return E_NOTIMPL;
}
static IPSFactoryBufferVtbl g_bpsf_vtbl = { bpsf_qi, bpsf_addref, bpsf_release, bpsf_create_proxy, bpsf_create_stub };
static BasePSFactory g_base_ps_factory = { { &g_bpsf_vtbl }, 1 };

/* ================================================================== Test 1: All 73 Exports Present */

static void test_export_resolution(HMODULE cb, HMODULE ole)
{
    char name[48];
    for (int i = 3; i <= 32; i++) {
        snprintf(name, sizeof(name), "ObjectStublessClient%d", i);
        FARPROC p = GetProcAddress(cb, name);
        CHECK(p != NULL, name);
    }
    for (int i = 3; i <= 32; i++) {
        snprintf(name, sizeof(name), "NdrProxyForwardingFunction%d", i);
        FARPROC p = GetProcAddress(cb, name);
        CHECK(p != NULL, name);
    }

    static const char *const k_cb_only[] = {
        "NdrExtStubInitialize",
        "NdrOleDllGetClassObject",
        "NdrOleInitializeExtension",
        "NdrpFindInterface",
        "HSTRING_UserSize64",
        "HSTRING_UserMarshal64",
        "HSTRING_UserUnmarshal64",
        "HSTRING_UserFree64",
    };
    for (size_t i = 0; i < sizeof(k_cb_only) / sizeof(k_cb_only[0]); i++) {
        CHECK(GetProcAddress(cb, k_cb_only[i]) != NULL, k_cb_only[i]);
    }

    static const char *const k_shared[] = {
        "CoQueryAuthenticationServices",
        "CoUnloadingWOW",
        "EnableHookObject",
        "GetHookInterface",
        "UpdateDCOMSettings",
    };
    for (size_t i = 0; i < sizeof(k_shared) / sizeof(k_shared[0]); i++) {
        CHECK(GetProcAddress(cb, k_shared[i]) != NULL, "shared export on combase");
        CHECK(GetProcAddress(ole, k_shared[i]) != NULL, "shared export on ole32");
    }
}

/* ================================================================== Test 2: ObjectStublessClient3..32 */

static void *WINAPI test_ndr_alloc(size_t n) { return CoTaskMemAlloc(n); }
static void WINAPI test_ndr_free(void *p) { CoTaskMemFree(p); }

static void build_oicf_proc(unsigned char *dst, unsigned short procnum)
{
    const unsigned short ps = (unsigned short)sizeof(void *);
    const unsigned short stack = (unsigned short)(4u * ps);
    /* Header: FC_AUTO_HANDLE(0x33), OI_OBJECT(0x04), procnum(2), stack(2) */
    dst[0] = 0x33;
    dst[1] = 0x04;
    dst[2] = (unsigned char)(procnum & 0xFF);
    dst[3] = (unsigned char)(procnum >> 8);
    dst[4] = (unsigned char)(stack & 0xFF);
    dst[5] = (unsigned char)(stack >> 8);
    /* Oi2 header: client_buf(8), server_buf(16), oi2(0x04=HasReturn), nparams(3) */
    dst[6] = 8;  dst[7] = 0;
    dst[8] = 16; dst[9] = 0;
    dst[10] = 0x04;
    dst[11] = 3;
    /* Param 0: [in] LONG a at offset 1*ps (attr = P_IN|P_BASE|P_BYVALUE = 0x00C8, FC_LONG=0x08) */
    dst[12] = 0xC8; dst[13] = 0x00;
    dst[14] = (unsigned char)(ps & 0xFF); dst[15] = (unsigned char)(ps >> 8);
    dst[16] = 0x08; dst[17] = 0x00;
    /* Param 1: [out] LONG *out at offset 2*ps (attr = P_OUT|P_BASE|P_SIMPLEREF = 0x0150, FC_LONG=0x08) */
    dst[18] = 0x50; dst[19] = 0x01;
    dst[20] = (unsigned char)((2 * ps) & 0xFF); dst[21] = (unsigned char)((2 * ps) >> 8);
    dst[22] = 0x08; dst[23] = 0x00;
    /* Param 2: [out, retval] HRESULT at offset 3*ps (attr = P_OUT|P_RETURN|P_BASE|P_BYVALUE = 0x00F0, FC_LONG=0x08) */
    dst[24] = 0xF0; dst[25] = 0x00;
    dst[26] = (unsigned char)((3 * ps) & 0xFF); dst[27] = (unsigned char)((3 * ps) >> 8);
    dst[28] = 0x08; dst[29] = 0x00;
}

static void test_object_stubless_clients(HMODULE cb, HMODULE rpc)
{
    typedef HRESULT (WINAPI *ndr_ole_gco_t)(const GUID *, const GUID *, void **,
                                            const TestProxyFileInfo **, const GUID *, TestPSFactoryBuf *);
    ndr_ole_gco_t pNdrOleGCO = (ndr_ole_gco_t)GetProcAddress(cb, "NdrOleDllGetClassObject");
    CHECK(pNdrOleGCO != NULL, "NdrOleDllGetClassObject resolved");
    if (!pNdrOleGCO) return;

    static unsigned char proc_fmt[33 * 30];
    static unsigned short fmt_off[33];
    static unsigned char type_fmt[8] = { 0 };
    memset(proc_fmt, 0, sizeof(proc_fmt));
    memset(fmt_off, 0, sizeof(fmt_off));
    for (unsigned short k = 3; k <= 32; k++) {
        fmt_off[k] = (unsigned short)(k * 30);
        build_oicf_proc(proc_fmt + fmt_off[k], k);
    }

    static MIDL_STUB_DESC stub_desc;
    memset(&stub_desc, 0, sizeof(stub_desc));
    stub_desc.pfnAllocate = test_ndr_alloc;
    stub_desc.pfnFree = test_ndr_free;
    stub_desc.pFormatTypes = type_fmt;
    stub_desc.Version = 0x50002;

    static TestStublessProxyInfo proxy_info;
    memset(&proxy_info, 0, sizeof(proxy_info));
    proxy_info.pStubDesc = &stub_desc;
    proxy_info.ProcFormatString = proc_fmt;
    proxy_info.FormatStringOffset = fmt_off;

    static TestProxyVtbl proxy_vtbl;
    memset(&proxy_vtbl, 0, sizeof(proxy_vtbl));
    proxy_vtbl.pStublessProxyInfo = &proxy_info;
    proxy_vtbl.piid = &IID_TestStubless;
    proxy_vtbl.Vtbl[0] = (void *)GetProcAddress(rpc, "IUnknown_QueryInterface_Proxy");
    proxy_vtbl.Vtbl[1] = (void *)GetProcAddress(rpc, "IUnknown_AddRef_Proxy");
    proxy_vtbl.Vtbl[2] = (void *)GetProcAddress(rpc, "IUnknown_Release_Proxy");
    for (int k = 3; k <= 32; k++) {
        char name[40];
        snprintf(name, sizeof(name), "ObjectStublessClient%d", k);
        proxy_vtbl.Vtbl[k] = (void *)GetProcAddress(cb, name);
    }

    static TestStubVtbl stub_vtbl;
    memset(&stub_vtbl, 0, sizeof(stub_vtbl));
    stub_vtbl.header.piid = &IID_TestStubless;
    stub_vtbl.header.DispatchTableCount = 33;

    static void *const proxy_vtbl_list[] = { &proxy_vtbl, NULL };
    static TestStubVtbl *const stub_vtbl_list[] = { &stub_vtbl, NULL };
    static const char *const names_arr[] = { "ITestStubless", NULL };
    static TestProxyFileInfo pfi;
    memset(&pfi, 0, sizeof(pfi));
    pfi.pProxyVtblList = proxy_vtbl_list;
    pfi.pStubVtblList = stub_vtbl_list;
    pfi.pNamesArray = names_arr;
    pfi.TableSize = 1;
    pfi.TableVersion = 2;

    static const TestProxyFileInfo *pfi_list[] = { &pfi, NULL };
    static TestPSFactoryBuf psf_buf;
    memset(&psf_buf, 0, sizeof(psf_buf));

    IPSFactoryBuffer *psf = NULL;
    ESP_BEGIN();
    HRESULT hr = pNdrOleGCO(&CLSID_TestStublessPS, &IID_IPSFactoryBuffer_Local, (void **)&psf,
                            pfi_list, &CLSID_TestStublessPS, &psf_buf);
    ESP_CHECK("NdrOleDllGetClassObject ESP drift");
    CHECK(hr == S_OK && psf != NULL, "NdrOleDllGetClassObject succeeded");
    if (!psf) return;

    /* Bad CLSID and invalid pointer checks */
    void *dummy_out = NULL;
    CHECK(pNdrOleGCO(&IID_TestMissing, &IID_IPSFactoryBuffer_Local, &dummy_out,
                     pfi_list, &CLSID_TestStublessPS, &psf_buf) == CLASS_E_CLASSNOTAVAILABLE,
          "NdrOleDllGetClassObject unknown CLSID");
    CHECK(pNdrOleGCO(&CLSID_TestStublessPS, &IID_IPSFactoryBuffer_Local, NULL,
                     pfi_list, &CLSID_TestStublessPS, &psf_buf) == E_POINTER,
          "NdrOleDllGetClassObject NULL ppv");
    CHECK(pNdrOleGCO((const GUID *)g_unmapped, &IID_IPSFactoryBuffer_Local, &dummy_out,
                     pfi_list, &CLSID_TestStublessPS, &psf_buf) == E_INVALIDARG,
          "NdrOleDllGetClassObject bad rclsid");

    IRpcProxyBuffer *pbuf = NULL;
    void *itf = NULL;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_TestStubless, &pbuf, &itf);
    CHECK(hr == S_OK && pbuf != NULL && itf != NULL, "CreateProxy for stubless interface");

    LoopbackChannel chan;
    memset(&chan, 0, sizeof(chan));
    chan.iface.lpVtbl = &g_lb_vtbl;
    chan.refs = 1;
    chan.dest_ctx = 3;

    if (pbuf && itf) {
        hr = IRpcProxyBuffer_Connect(pbuf, &chan.iface);
        CHECK(hr == S_OK, "Connect stubless proxy to loopback channel");

        typedef HRESULT (WINAPI *stubless_method_t)(void *This, LONG a, LONG *out);
        void **vtbl = *(void ***)itf;
        int all_ok = 1;
        for (int k = 3; k <= 32; k++) {
            stubless_method_t fn = (stubless_method_t)vtbl[k];
            LONG out_val = -1;
            LONG in_val = 10 + k;
            chan.last_procnum = 0;
            chan.last_arg_in = 0;
            ESP_BEGIN();
            HRESULT call_hr = fn(itf, in_val, &out_val);
            ESP_CHECK("ObjectStublessClientN ESP drift");
            HRESULT expect_hr = (k == 32) ? S_FALSE : S_OK;
            LONG expect_out = in_val * 7 + k;
            if (call_hr != expect_hr || chan.last_procnum != (ULONG)k ||
                chan.last_arg_in != in_val || out_val != expect_out) {
                printf("FAIL ObjectStublessClient%d: hr=0x%lx proc=%lu arg=%ld out=%ld (expect %ld)\n",
                       k, (unsigned long)call_hr, (unsigned long)chan.last_procnum,
                       (long)chan.last_arg_in, (long)out_val, (long)expect_out);
                all_ok = 0;
            }
        }
        CHECK(all_ok, "All 30 ObjectStublessClient3..32 dispatched cleanly via NDR");

        IRpcProxyBuffer_Disconnect(pbuf);
        IRpcProxyBuffer_Release(pbuf);
    }
    IPSFactoryBuffer_Release(psf);
}

/* ================================================================== Test 3: NdrProxyForwardingFunction3..32 */

static void test_proxy_forwarding(HMODULE cb, HMODULE rpc)
{
    typedef HRESULT (WINAPI *ndr_ole_gco_t)(const GUID *, const GUID *, void **,
                                            const TestProxyFileInfo **, const GUID *, TestPSFactoryBuf *);
    ndr_ole_gco_t pNdrOleGCO = (ndr_ole_gco_t)GetProcAddress(cb, "NdrOleDllGetClassObject");
    CHECK(pNdrOleGCO != NULL, "NdrOleDllGetClassObject resolved");
    if (!pNdrOleGCO) return;

    DWORD reg_cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestBasePS, (IUnknown *)&g_base_ps_factory.iface,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject for base PS factory");
    hr = CoRegisterPSClsid(&IID_TestBase, &CLSID_TestBasePS);
    CHECK(hr == S_OK, "CoRegisterPSClsid for IID_TestBase");

    static TestProxyVtbl deriv_vtbl;
    memset(&deriv_vtbl, 0, sizeof(deriv_vtbl));
    deriv_vtbl.pStublessProxyInfo = NULL;
    deriv_vtbl.piid = &IID_TestDerived;
    deriv_vtbl.Vtbl[0] = (void *)GetProcAddress(rpc, "IUnknown_QueryInterface_Proxy");
    deriv_vtbl.Vtbl[1] = (void *)GetProcAddress(rpc, "IUnknown_AddRef_Proxy");
    deriv_vtbl.Vtbl[2] = (void *)GetProcAddress(rpc, "IUnknown_Release_Proxy");
    for (int k = 3; k <= 32; k++) {
        char name[48];
        snprintf(name, sizeof(name), "NdrProxyForwardingFunction%d", k);
        deriv_vtbl.Vtbl[k] = (void *)GetProcAddress(cb, name);
    }

    static TestStubVtbl deriv_stub;
    memset(&deriv_stub, 0, sizeof(deriv_stub));
    deriv_stub.header.piid = &IID_TestDerived;
    deriv_stub.header.DispatchTableCount = 33;

    static void *const deriv_pv_list[] = { &deriv_vtbl, NULL };
    static TestStubVtbl *const deriv_sv_list[] = { &deriv_stub, NULL };
    static const char *const deriv_names[] = { "ITestDerived", NULL };
    static const GUID *deriv_deleg_iids[] = { &IID_TestBase };

    static TestProxyFileInfo deriv_pfi;
    memset(&deriv_pfi, 0, sizeof(deriv_pfi));
    deriv_pfi.pProxyVtblList = deriv_pv_list;
    deriv_pfi.pStubVtblList = deriv_sv_list;
    deriv_pfi.pNamesArray = deriv_names;
    deriv_pfi.pDelegatedIIDs = deriv_deleg_iids;
    deriv_pfi.TableSize = 1;
    deriv_pfi.TableVersion = 2;

    static const TestProxyFileInfo *deriv_list[] = { &deriv_pfi, NULL };
    static TestPSFactoryBuf deriv_psf_buf;
    memset(&deriv_psf_buf, 0, sizeof(deriv_psf_buf));

    IPSFactoryBuffer *psf = NULL;
    hr = pNdrOleGCO(&CLSID_TestDerivedPS, &IID_IPSFactoryBuffer_Local, (void **)&psf,
                    deriv_list, &CLSID_TestDerivedPS, &deriv_psf_buf);
    CHECK(hr == S_OK && psf != NULL, "NdrOleDllGetClassObject for delegating proxy");

    if (psf) {
        IRpcProxyBuffer *pbuf = NULL;
        void *itf = NULL;
        hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_TestDerived, &pbuf, &itf);
        CHECK(hr == S_OK && pbuf != NULL && itf != NULL, "CreateProxy for delegating interface");
        if (pbuf && itf) {
            typedef HRESULT (WINAPI *fwd_method_t)(void *This, LONG a, LONG b, LONG *out);
            void **vtbl = *(void ***)itf;
            int all_ok = 1;
            for (int k = 3; k <= 32; k++) {
                fwd_method_t fn = (fwd_method_t)vtbl[k];
                LONG out_val = -1;
                g_base_obj.last_slot = 0;
                ESP_BEGIN();
                HRESULT call_hr = fn(itf, k, 5, &out_val);
                ESP_CHECK("NdrProxyForwardingFunctionN ESP drift");
                LONG expect_out = k * 100 + 5 + k;
                if (call_hr != S_OK || g_base_obj.last_slot != k || out_val != expect_out) {
                    printf("FAIL NdrProxyForwardingFunction%d: hr=0x%lx slot=%ld out=%ld (expect %ld)\n",
                           k, (unsigned long)call_hr, (long)g_base_obj.last_slot,
                           (long)out_val, (long)expect_out);
                    all_ok = 0;
                }
            }
            CHECK(all_ok, "All 30 NdrProxyForwardingFunction3..32 forwarded cleanly to base proxy");
            IRpcProxyBuffer_Release(pbuf);
        }
        IPSFactoryBuffer_Release(psf);
    }

    /* Missing base_object must raise RPC_S_CANNOT_SUPPORT (1764) */
    {
        struct {
            void *lpVtbl;
            void *PVtbl;
            LONG refs;
            const GUID *piid;
            void *outer;
            void *factory;
            void *channel;
            void *base_proxy;
            void *base_object;
        } fake_proxy;
        memset(&fake_proxy, 0, sizeof(fake_proxy));
        typedef void (__cdecl *fwd0_t)(void *);
        fwd0_t pFwd3 = (fwd0_t)GetProcAddress(cb, "NdrProxyForwardingFunction3");
        EXPECT_RAISE(RPC_S_CANNOT_SUPPORT, pFwd3(&fake_proxy.PVtbl),
                     "NdrProxyForwardingFunction3 with NULL base_object raises RPC_S_CANNOT_SUPPORT");
    }

    if (reg_cookie) CoRevokeClassObject(reg_cookie);
}

/* ================================================================== Test 4: Remaining NDR Extensions */

static int WINAPI custom_iid_lookup(const GUID *riid, int *pIndex)
{
    if (IsEqualIID(riid, &IID_TestBase)) {
        *pIndex = 7;
        return 1;
    }
    return 0;
}

static void test_ndr_extensions(HMODULE cb, HMODULE rpc)
{
    typedef void (WINAPI *ext_stub_init_t)(RPC_MESSAGE *, MIDL_STUB_MESSAGE *, const MIDL_STUB_DESC *, IRpcChannelBuffer *);
    typedef HRESULT (WINAPI *init_ext_t)(const void **, const void **);
    typedef BOOL (WINAPI *find_iface_t)(const TestProxyFileInfo **, const GUID *, const TestProxyFileInfo **, LONG *);

    ext_stub_init_t pExtStubInit = (ext_stub_init_t)GetProcAddress(cb, "NdrExtStubInitialize");
    init_ext_t pInitExt = (init_ext_t)GetProcAddress(cb, "NdrOleInitializeExtension");
    find_iface_t pFindIface = (find_iface_t)GetProcAddress(cb, "NdrpFindInterface");
    CHECK(pExtStubInit && pInitExt && pFindIface, "NDR extension functions resolved");
    if (!(pExtStubInit && pInitExt && pFindIface)) return;

    /* NdrExtStubInitialize */
    {
        RPC_MESSAGE msg;
        MIDL_STUB_MESSAGE sm;
        MIDL_STUB_DESC desc;
        LoopbackChannel chan;
        unsigned char buf[16] = { 1, 2, 3, 4 };
        memset(&msg, 0, sizeof(msg));
        memset(&sm, 0xCC, sizeof(sm));
        memset(&desc, 0, sizeof(desc));
        memset(&chan, 0, sizeof(chan));
        msg.Buffer = buf;
        msg.BufferLength = sizeof(buf);
        desc.pfnAllocate = test_ndr_alloc;
        desc.pfnFree = test_ndr_free;
        chan.iface.lpVtbl = &g_lb_vtbl;
        chan.refs = 1;
        chan.dest_ctx = 0x12;

        ESP_BEGIN();
        pExtStubInit(&msg, &sm, &desc, &chan.iface);
        ESP_CHECK("NdrExtStubInitialize ESP drift");
        CHECK(sm.RpcMsg == &msg, "NdrExtStubInitialize sets RpcMsg");
        CHECK(sm.StubDesc == &desc, "NdrExtStubInitialize sets StubDesc");
        CHECK(sm.pRpcChannelBuffer == &chan.iface, "NdrExtStubInitialize sets pRpcChannelBuffer");
        CHECK(sm.dwDestContext == 0x12, "NdrExtStubInitialize queries GetDestCtx");
        CHECK(sm.dwStubPhase == 0, "NdrExtStubInitialize zeroes dwStubPhase");

        /* Invalid/NULL args raise RPC_S_INVALID_ARG */
        EXPECT_RAISE(RPC_S_INVALID_ARG, pExtStubInit(NULL, &sm, &desc, NULL),
                     "NdrExtStubInitialize(NULL msg) raises RPC_S_INVALID_ARG");
        EXPECT_RAISE(RPC_S_INVALID_ARG, pExtStubInit(&msg, (MIDL_STUB_MESSAGE *)g_unmapped, &desc, NULL),
                     "NdrExtStubInitialize(unmapped sm) raises RPC_S_INVALID_ARG");
        EXPECT_RAISE(RPC_S_INVALID_ARG, pExtStubInit(&msg, &sm, &desc, (IRpcChannelBuffer *)g_unmapped),
                     "NdrExtStubInitialize(unmapped chan) raises RPC_S_INVALID_ARG");
    }

    /* NdrOleInitializeExtension */
    {
        const void *ext_tbl = NULL;
        const void *fwd_tbl = NULL;
        ESP_BEGIN();
        HRESULT hr = pInitExt(&ext_tbl, &fwd_tbl);
        ESP_CHECK("NdrOleInitializeExtension ESP drift");
        CHECK(hr == S_OK && ext_tbl != NULL && fwd_tbl != NULL, "NdrOleInitializeExtension returned tables");
        if (ext_tbl && fwd_tbl) {
            void *const *ext_ptrs = (void *const *)ext_tbl;
            void *const *fwd_ptrs = (void *const *)fwd_tbl;
            CHECK(ext_ptrs[0] == (void *)GetProcAddress(rpc, "NdrDllGetClassObject"),
                  "NdrOleInitializeExtension ext[0] == rpcrt4!NdrDllGetClassObject");
            CHECK(fwd_ptrs[0] == (void *)GetProcAddress(cb, "ObjectStublessClient3"),
                  "NdrOleInitializeExtension fwd[0] == combase!ObjectStublessClient3");
            CHECK(fwd_ptrs[30] == (void *)GetProcAddress(cb, "NdrProxyForwardingFunction3"),
                  "NdrOleInitializeExtension fwd[30] == combase!NdrProxyForwardingFunction3");
            CHECK(fwd_ptrs[60] == (void *)GetProcAddress(cb, "NdrOleDllGetClassObject"),
                  "NdrOleInitializeExtension fwd[60] == combase!NdrOleDllGetClassObject");
        }
        CHECK(pInitExt(NULL, NULL) == E_INVALIDARG, "NdrOleInitializeExtension(NULL, NULL) -> E_INVALIDARG");
        CHECK(pInitExt((const void **)g_unmapped, &fwd_tbl) == E_POINTER,
              "NdrOleInitializeExtension(unmapped, ...) -> E_POINTER");
    }

    /* NdrpFindInterface */
    {
        TestStubVtbl s0, s1;
        memset(&s0, 0, sizeof(s0));
        memset(&s1, 0, sizeof(s1));
        s0.header.piid = &IID_TestStubless;
        s1.header.piid = &IID_TestDerived;
        TestStubVtbl *slist[] = { &s0, &s1 };

        TestProxyFileInfo f_linear, f_cb;
        memset(&f_linear, 0, sizeof(f_linear));
        memset(&f_cb, 0, sizeof(f_cb));
        f_linear.pStubVtblList = slist;
        f_linear.TableSize = 2;
        f_cb.pIIDLookupRtn = custom_iid_lookup;
        f_cb.TableSize = 1;

        const TestProxyFileInfo *list[] = { &f_linear, &f_cb, NULL };
        const TestProxyFileInfo *found = NULL;
        LONG idx = -1;

        ESP_BEGIN();
        BOOL ok = pFindIface(list, &IID_TestDerived, &found, &idx);
        ESP_CHECK("NdrpFindInterface ESP drift");
        CHECK(ok && found == &f_linear && idx == 1, "NdrpFindInterface linear match idx=1");

        found = NULL; idx = -1;
        ok = pFindIface(list, &IID_TestBase, &found, &idx);
        CHECK(ok && found == &f_cb && idx == 7, "NdrpFindInterface callback lookup match idx=7");

        found = (const TestProxyFileInfo *)(uintptr_t)0x1234; idx = 99;
        ok = pFindIface(list, &IID_TestMissing, &found, &idx);
        CHECK(!ok && found == NULL && idx == 0, "NdrpFindInterface miss resets outs and returns FALSE");

        CHECK(!pFindIface(NULL, &IID_TestDerived, &found, &idx), "NdrpFindInterface NULL list");
        CHECK(!pFindIface(list, (const GUID *)g_unmapped, &found, &idx), "NdrpFindInterface unmapped riid");
        CHECK(!pFindIface(list, &IID_TestDerived, (const TestProxyFileInfo **)g_unmapped, &idx),
              "NdrpFindInterface unmapped ppInfo");
    }
}

/* ================================================================== Test 5: HSTRING_User*64 */

typedef struct HSTRING__ *HSTRING_;
typedef struct {
    ULONG Flags;
    MIDL_STUB_MESSAGE *pStubMsg;
    const unsigned char *pReserve;
    ULONG Signature;
    int CBType;
    const unsigned char *pFormat;
    const unsigned char *pTypeFormat;
} TestUserMarshalCB;

static void test_hstring_user64(HMODULE cb)
{
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, uint32_t, HSTRING_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_);
    typedef const WCHAR *(WINAPI *wraw_t)(HSTRING_, uint32_t *);
    typedef ULONG (WINAPI *hsz64_t)(ULONG *, ULONG, HSTRING_ *);
    typedef unsigned char *(WINAPI *hm64_t)(ULONG *, unsigned char *, HSTRING_ *);
    typedef unsigned char *(WINAPI *hu64_t)(ULONG *, unsigned char *, HSTRING_ *);
    typedef void (WINAPI *hf64_t)(ULONG *, HSTRING_ *);

    wcs_t  pCreate = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wds_t  pDelete = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
    wraw_t pRaw    = (wraw_t)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    hsz64_t pSz64  = (hsz64_t)GetProcAddress(cb, "HSTRING_UserSize64");
    hm64_t  pMa64  = (hm64_t)GetProcAddress(cb, "HSTRING_UserMarshal64");
    hu64_t  pUn64  = (hu64_t)GetProcAddress(cb, "HSTRING_UserUnmarshal64");
    hf64_t  pFr64  = (hf64_t)GetProcAddress(cb, "HSTRING_UserFree64");
    CHECK(pCreate && pDelete && pRaw && pSz64 && pMa64 && pUn64 && pFr64, "HSTRING_User*64 resolved");
    if (!(pCreate && pDelete && pRaw && pSz64 && pMa64 && pUn64 && pFr64)) return;

    HSTRING_ hs = NULL;
    CHECK(pCreate(L"Hello64_CB1", 11, &hs) == S_OK && hs != NULL, "WindowsCreateString");

    /* 5a. Remote round-trip with unaligned start=1 */
    {
        ULONG flags = 0; /* MSHCTX_LOCAL */
        ESP_BEGIN();
        ULONG sz = pSz64(&flags, 1, &hs);
        ESP_CHECK("HSTRING_UserSize64 ESP drift");
        /* align(1,7)=8 + 4(tag) + 4(len) + 22(11*2) = 38 */
        CHECK(sz == 38, "HSTRING_UserSize64(start=1, 11 chars) == 38");

        unsigned char rawbuf[128];
        memset(rawbuf, 0xAA, sizeof(rawbuf));
        unsigned char *base = (unsigned char *)(((uintptr_t)rawbuf + 7u) & ~(uintptr_t)7u);
        ESP_BEGIN();
        unsigned char *end_m = pMa64(&flags, base + 1, &hs);
        ESP_CHECK("HSTRING_UserMarshal64 ESP drift");
        CHECK((size_t)(end_m - base) == sz, "HSTRING_UserMarshal64 exact byte length");

        HSTRING_ hout = NULL;
        ESP_BEGIN();
        unsigned char *end_u = pUn64(&flags, base + 1, &hout);
        ESP_CHECK("HSTRING_UserUnmarshal64 ESP drift");
        uint32_t len = 0;
        CHECK(end_u == end_m && hout != NULL && wcscmp(pRaw(hout, &len), L"Hello64_CB1") == 0 && len == 11,
              "HSTRING_UserUnmarshal64 remote round-trip mismatch");

        ESP_BEGIN();
        pFr64(&flags, &hout);
        ESP_CHECK("HSTRING_UserFree64 ESP drift");
        CHECK(hout == NULL, "HSTRING_UserFree64 cleared handle");
    }

    /* 5b. Empty HSTRING (NULL) remote round-trip */
    {
        ULONG flags = 0;
        HSTRING_ empty = NULL;
        ULONG sz = pSz64(&flags, 0, &empty);
        CHECK(sz == 8, "HSTRING_UserSize64(empty) == 8");
        unsigned char rawbuf[64];
        unsigned char *base = (unsigned char *)(((uintptr_t)rawbuf + 7u) & ~(uintptr_t)7u);
        unsigned char *end_m = pMa64(&flags, base, &empty);
        CHECK((size_t)(end_m - base) == 8, "HSTRING_UserMarshal64(empty) wrote 8 bytes");
        HSTRING_ hout = hs; /* verify existing value replaced cleanly? No, duplicate first so hs stays alive */
        HSTRING_ dup = NULL;
        pCreate(L"Old", 3, &dup);
        hout = dup;
        unsigned char *end_u = pUn64(&flags, base, &hout);
        CHECK(end_u == end_m && hout == NULL, "HSTRING_UserUnmarshal64(empty) replaced old with NULL");
    }

    /* 5c. Inproc (MSHCTX_INPROC = 3) round-trip using WDT_INPROC64_CALL via USER_MARSHAL_CB (Win11 26100) */
    {
        unsigned char rawbuf[64];
        memset(rawbuf, 0xCC, sizeof(rawbuf));
        unsigned char *base = (unsigned char *)(((uintptr_t)rawbuf + 7u) & ~(uintptr_t)7u);
        MIDL_STUB_MESSAGE sm;
        memset(&sm, 0, sizeof(sm));
        sm.BufferStart = base;
        sm.BufferEnd = base + 32;
        TestUserMarshalCB cb_in;
        memset(&cb_in, 0, sizeof(cb_in));
        cb_in.Flags = (0x0010u << 16) | 3u; /* MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION) */
        cb_in.pStubMsg = &sm;
        cb_in.Signature = 0x55535243u; /* 'USRC' */

        ULONG sz = pSz64(&cb_in.Flags, 0, &hs);
        CHECK(sz == 16, "HSTRING_UserSize64(inproc) == 16");
        unsigned char *end_m = pMa64(&cb_in.Flags, base, &hs);
        CHECK((size_t)(end_m - base) == 16, "HSTRING_UserMarshal64(inproc) wrote 16 bytes");
        DWORD wire_tag = 0, wire_pad = 0xFFFFFFFFu;
        memcpy(&wire_tag, base, 4);
        memcpy(&wire_pad, base + 4, 4);
        CHECK(wire_tag == 0x50746457u && wire_pad == 0, "WDT_INPROC64_CALL tag + zeroed pad");

        HSTRING_ hout = NULL;
        unsigned char *end_u = pUn64(&cb_in.Flags, base, &hout);
        uint32_t len = 0;
        CHECK(end_u == end_m && hout != NULL && wcscmp(pRaw(hout, &len), L"Hello64_CB1") == 0 && len == 11,
              "HSTRING_UserUnmarshal64(inproc) round-trip");

        /* Bare ULONG flags = MSHCTX_INPROC without USER_MARSHAL_CB raises E_OUTOFMEMORY (0x8007000E) on Win11 26100 */
        ULONG bare_in = 3;
        CHECK(pSz64(&bare_in, 0, &hs) == 16, "HSTRING_UserSize64(bare inproc) == 16");
        EXPECT_RAISE(0x8007000Eu, pMa64(&bare_in, base, &hs),
                     "HSTRING_UserMarshal64(bare inproc) raises E_OUTOFMEMORY (Win11 26100)");

        /* Unmarshalling goes by the context in the flags, the tag is not validated (Windows writes the INPROC tag
         * in every context; Wine's combase string.c test_marshal): under remote flags the same bytes read as a
         * byte count (the zero padding), an empty string */
        ULONG remote_flags = 0;
        HSTRING_ bad_out = NULL;
        CHECK(pUn64(&remote_flags, base, &bad_out) == base + 8 && bad_out == NULL, "HSTRING_UserUnmarshal64 goes by the context, not the tag");

        pFr64(&cb_in.Flags, &hout);
        CHECK(hout == NULL, "HSTRING_UserFree64(inproc) cleared handle");
    }

    /* 5d. Malformed buffer & overflow & invalid pointer rejection */
    {
        unsigned char rawbuf[64];
        memset(rawbuf, 0, sizeof(rawbuf));
        unsigned char *base = (unsigned char *)(((uintptr_t)rawbuf + 7u) & ~(uintptr_t)7u);
        HSTRING_ hout = NULL;

        /* Bad tag */
        DWORD bad_tag = 0xDEADBEEFu;
        memcpy(base, &bad_tag, 4);
        ULONG flags = 0;
        CHECK(pUn64(&flags, base, &hout) == base + 8 && hout == NULL, "HSTRING_UserUnmarshal64 does not validate the tag (as Windows)");

        /* Truncated USER_MARSHAL_CB_ buffer */
        DWORD rtag = 0x52746457u;
        DWORD big_len = 100;
        memcpy(base + 0, &rtag, 4);
        memcpy(base + 4, &big_len, 4);
        MIDL_STUB_MESSAGE sm;
        memset(&sm, 0, sizeof(sm));
        sm.BufferStart = base;
        sm.BufferEnd = base + 12; /* too short for 100 WCHARs (200 bytes) */
        TestUserMarshalCB cb_um;
        memset(&cb_um, 0, sizeof(cb_um));
        cb_um.Flags = 0;
        cb_um.pStubMsg = &sm;
        cb_um.Signature = 0x55535243u; /* 'USRC' */
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pUn64(&cb_um.Flags, base, &hout),
                     "HSTRING_UserUnmarshal64 rejects truncated buffer via USER_MARSHAL_CB");

        /* Oversized length (>16M chars) */
        DWORD huge_len = 0x7FFFFFFFu;
        memcpy(base + 4, &huge_len, 4);
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pUn64(&flags, base, &hout),
                     "HSTRING_UserUnmarshal64 rejects oversized length");

        /* UserSize64 integer overflow */
        EXPECT_RAISE(RPC_S_INVALID_BOUND, pSz64(&flags, 0xFFFFFFFCu, &hs),
                     "HSTRING_UserSize64 catches 32-bit size overflow");

        /* NULL buffer */
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pMa64(&flags, NULL, &hs),
                     "HSTRING_UserMarshal64(NULL buf) raises RPC_X_BAD_STUB_DATA");
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, pUn64(&flags, NULL, &hout),
                     "HSTRING_UserUnmarshal64(NULL buf) raises RPC_X_BAD_STUB_DATA");

        /* Unmapped flags / ph */
        EXPECT_RAISE(RPC_X_NULL_REF_POINTER, pSz64((ULONG *)g_unmapped, 0, &hs),
                     "HSTRING_UserSize64(unmapped flags) raises RPC_X_NULL_REF_POINTER");
        EXPECT_RAISE(RPC_X_NULL_REF_POINTER, pUn64(&flags, base, (HSTRING_ *)g_unmapped),
                     "HSTRING_UserUnmarshal64(unmapped ph) raises RPC_X_NULL_REF_POINTER");
    }

    pDelete(hs);
}

/* ================================================================== Test 6: 5 Shared combase ∩ ole32 */

typedef struct IHookOleObject_Test IHookOleObject_Test;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IHookOleObject_Test *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IHookOleObject_Test *);
    ULONG   (WINAPI *Release)(IHookOleObject_Test *);
    HRESULT (WINAPI *EnableHook)(IHookOleObject_Test *, BOOL);
    HRESULT (WINAPI *IsHookEnabled)(IHookOleObject_Test *, BOOL *);
} IHookOleObject_TestVtbl;
struct IHookOleObject_Test { const IHookOleObject_TestVtbl *lpVtbl; };

static void test_shared_ole32_combase(HMODULE mod, const char *label)
{
    typedef HRESULT (WINAPI *qas_t)(DWORD *, SOLE_AUTHENTICATION_SERVICE **);
    typedef HRESULT (WINAPI *wow_t)(BOOL);
    typedef HRESULT (WINAPI *eho_t)(BOOL, BOOL *);
    typedef HRESULT (WINAPI *ghi_t)(void **);
    typedef HRESULT (WINAPI *uds_t)(void);

    qas_t pQAS = (qas_t)GetProcAddress(mod, "CoQueryAuthenticationServices");
    wow_t pWOW = (wow_t)GetProcAddress(mod, "CoUnloadingWOW");
    eho_t pEHO = (eho_t)GetProcAddress(mod, "EnableHookObject");
    ghi_t pGHI = (ghi_t)GetProcAddress(mod, "GetHookInterface");
    uds_t pUDS = (uds_t)GetProcAddress(mod, "UpdateDCOMSettings");
    CHECK(pQAS && pWOW && pEHO && pGHI && pUDS, label);
    if (!(pQAS && pWOW && pEHO && pGHI && pUDS)) return;

    /* CoQueryAuthenticationServices */
    {
        DWORD count = 0;
        SOLE_AUTHENTICATION_SERVICE *svcs = NULL;
        ESP_BEGIN();
        HRESULT hr = pQAS(&count, &svcs);
        ESP_CHECK("CoQueryAuthenticationServices ESP drift");
        CHECK(hr == S_OK && count >= 1 && svcs != NULL, "CoQueryAuthenticationServices succeeded");
        if (svcs) {
            int has_ntlm = 0;
            for (DWORD i = 0; i < count; i++) {
                if (svcs[i].dwAuthnSvc == RPC_C_AUTHN_WINNT && svcs[i].hr == S_OK) has_ntlm = 1;
            }
            CHECK(has_ntlm, "CoQueryAuthenticationServices includes RPC_C_AUTHN_WINNT");
            CoTaskMemFree(svcs);
        }
        CHECK(pQAS(NULL, &svcs) == E_INVALIDARG, "CoQueryAuthenticationServices(NULL count)");
        CHECK(pQAS(&count, NULL) == E_INVALIDARG, "CoQueryAuthenticationServices(NULL svcs)");
        CHECK(pQAS((DWORD *)g_unmapped, &svcs) == E_INVALIDARG, "CoQueryAuthenticationServices(unmapped count)");
    }

    /* EnableHookObject + GetHookInterface (Win11 26100: E_UNEXPECTED / E_NOINTERFACE) */
    {
        BOOL prev = TRUE;
        IHookOleObject_Test *hook = (IHookOleObject_Test *)(uintptr_t)0x1234;
        CHECK(pEHO(FALSE, NULL) == E_UNEXPECTED, "EnableHookObject(FALSE, NULL) -> E_UNEXPECTED (Win11 26100)");
        ESP_BEGIN();
        HRESULT hr = pGHI((void **)&hook);
        ESP_CHECK("GetHookInterface ESP drift");
        CHECK(hr == E_NOINTERFACE && hook == NULL, "GetHookInterface disabled -> E_NOINTERFACE");

        ESP_BEGIN();
        hr = pEHO(TRUE, &prev);
        ESP_CHECK("EnableHookObject ESP drift");
        CHECK(hr == E_UNEXPECTED, "EnableHookObject(TRUE, &prev) -> E_UNEXPECTED (Win11 26100)");

        hr = pGHI((void **)&hook);
        CHECK(hr == E_NOINTERFACE && hook == NULL, "GetHookInterface stays E_NOINTERFACE");

        hr = pEHO(FALSE, &prev);
        CHECK(hr == E_UNEXPECTED, "EnableHookObject(FALSE, &prev) -> E_UNEXPECTED (Win11 26100)");
        CHECK(pEHO(TRUE, (BOOL *)g_unmapped) == E_POINTER, "EnableHookObject(unmapped pfEnable) -> E_POINTER");
        CHECK(pGHI(NULL) == E_POINTER, "GetHookInterface(NULL) -> E_POINTER");
        CHECK(pGHI((void **)g_unmapped) == E_POINTER, "GetHookInterface(unmapped) -> E_POINTER");
    }

    /* CoUnloadingWOW */
    {
        ESP_BEGIN();
        HRESULT hr1 = pWOW(TRUE);
        HRESULT hr2 = pWOW(FALSE);
        ESP_CHECK("CoUnloadingWOW ESP drift");
        CHECK(hr1 == S_OK && hr2 == S_OK, "CoUnloadingWOW(TRUE/FALSE) -> S_OK");
    }

    /* UpdateDCOMSettings */
    {
        ESP_BEGIN();
        HRESULT hr = pUDS();
        ESP_CHECK("UpdateDCOMSettings ESP drift");
        CHECK(hr == S_OK, "UpdateDCOMSettings -> S_OK");
    }
}

int main(void)
{
    g_unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    HMODULE cb  = LoadLibraryA("combase.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(cb != NULL && ole != NULL && rpc != NULL, "LoadLibrary combase/ole32/rpcrt4");

    if (cb && ole && rpc) {
        test_export_resolution(cb, ole);
        test_object_stubless_clients(cb, rpc);
        test_proxy_forwarding(cb, rpc);
        test_ndr_extensions(cb, rpc);
        test_hstring_user64(cb);
        test_shared_ole32_combase(cb, "shared exports via combase.dll");
        test_shared_ole32_combase(ole, "shared exports via ole32.dll");
    }

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_unmapped) VirtualFree(g_unmapped, 0, MEM_RELEASE);

    printf("combase_proxy_554: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("COMBASE_PROXY_554 OK\n");
    return g_fail ? 1 : 0;
}
