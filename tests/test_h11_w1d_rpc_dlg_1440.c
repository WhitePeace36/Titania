/*
 * Regression tests for Hunt-11 Wave 1D (RPC proxy/stub, NDR, rpcrt4, comdlg32):
 *   H11O-1: tt_ndr_proxy_channel owned ref (no cross-thread channel UAF; NdrProxyInitialize/GetBuffer ref balance)
 *   H11O-3: comdlg_print private HWND->state map (guest DWLP_USER write in PrintDlgW/PageSetupDlgW hooks)
 *   H11O-4: rpcproxy/rpcrt4_ext COM interface probes + AppCall (CStdStubBuffer_Connect/Invoke, proxy Connect, NdrpCreateProxy/Stub)
 *   H11O-5: PrintDlgExW nPageRanges cap + lpPageRanges probe (still preserves PD_NOPAGENUMS skip)
 *   H11O-7: rpcrt4 UuidCreateSequential off-lock GetAdaptersInfo/write + rpcrt4_ext off-lock RpcError/Object/DCOM/IpPort/Mutex
 *   H11O-8: comdlg_extra FindTextW/ReplaceTextW sanity (new (std::nothrow))
 *   H11O-9: ComDlg hooks tt_code_executable + AppCall, and PrintDlgExA creates ANSI dialog (IsWindowUnicode == FALSE)
 */
#define COBJMACROS
#define USE_STUBLESS_PROXY
#define _WIN32_WINNT 0x0A00
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcproxy.h>
#include <commdlg.h>
#include <cderr.h>
#include <dlgs.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        g_fails++; \
        if (g_fails <= 40) { \
            printf("FAIL line %d: ", __LINE__); \
            printf(__VA_ARGS__); \
            printf(" (gle=%lu)\n", e_); \
            fflush(stdout); \
        } \
    } \
} while (0)

/* ================================================================== H11O-1 & H11O-4: MIDL proxy/stub fixtures */

static const IID IID_IH11Test = { 0x6b110001, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };
static const CLSID CLSID_H11PS = { 0x6b110002, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };
static const IID IID_IH11BadPS = { 0x6b110003, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };
static const CLSID CLSID_H11BadPS = { 0x6b110004, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };

static void __RPC_STUB IH11Test_Raise_Stub(IRpcStubBuffer *This, IRpcChannelBuffer *ch, PRPC_MESSAGE msg, DWORD *phase)
{
    (void)This; (void)ch; (void)msg; (void)phase;
    RpcRaiseException((RPC_STATUS)E_ACCESSDENIED);
}

static BYTE g_nx_stub_data[64];
static PRPC_STUB_FUNCTION g_h11_dispatch[] = {
    IH11Test_Raise_Stub,
    (PRPC_STUB_FUNCTION)(void *)g_nx_stub_data,
    NULL /* populated at runtime with PAGE_NOACCESS pointer */
};
static CStdPSFactoryBuffer g_h11_factory = { 0, 0, 0, 0 };
static ULONG WINAPI h11_stub_release(IRpcStubBuffer *This)
{
    return NdrCStdStubBuffer_Release(This, (IPSFactoryBuffer *)&g_h11_factory);
}
static CInterfaceStubVtbl g_h11_stub_vtbl = {
    { &IID_IH11Test, NULL, 6, &g_h11_dispatch[-3] },
    {
        CStdStubBuffer_QueryInterface,
        CStdStubBuffer_AddRef,
        h11_stub_release,
        CStdStubBuffer_Connect,
        CStdStubBuffer_Disconnect,
        CStdStubBuffer_Invoke,
        CStdStubBuffer_IsIIDSupported,
        CStdStubBuffer_CountRefs,
        CStdStubBuffer_DebugServerQueryInterface,
        CStdStubBuffer_DebugServerRelease
    }
};
static CINTERFACE_PROXY_VTABLE(6) g_h11_proxy_vtbl = {
    { NULL, &IID_IH11Test },
    { IUnknown_QueryInterface_Proxy, IUnknown_AddRef_Proxy, IUnknown_Release_Proxy,
      (void *)(LONG_PTR)-1, (void *)(LONG_PTR)-1, (void *)(LONG_PTR)-1 }
};
static const CInterfaceProxyVtbl *const g_h11_proxies[] = { (const CInterfaceProxyVtbl *)&g_h11_proxy_vtbl, NULL };
static const CInterfaceStubVtbl *const g_h11_stubs[] = { &g_h11_stub_vtbl, NULL };
static const PCInterfaceName g_h11_names[] = { "IH11Test", NULL };
static int __stdcall h11_lookup(const IID *iid, int *idx)
{
    if (IsEqualIID(iid, &IID_IH11Test)) { *idx = 0; return 1; }
    return 0;
}
static const ProxyFileInfo g_h11_pfi = {
    (const PCInterfaceProxyVtblList *)g_h11_proxies,
    (const PCInterfaceStubVtblList *)g_h11_stubs,
    g_h11_names, NULL, h11_lookup, 1, 2, NULL, 0, 0, 0
};
static const ProxyFileInfo *g_h11_file_list[] = { &g_h11_pfi, NULL };

/* Mock IRpcChannelBuffer that detects any AddRef after Release reaches 0 (UAF) */
typedef struct MockChan {
    IRpcChannelBufferVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG dead;
    BYTE buf[64];
} MockChan;

static volatile LONG g_chan_uaf_hits = 0;
static volatile LONG g_chan_neg_hits = 0;

static HRESULT WINAPI mc_qi(IRpcChannelBuffer *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcChannelBuffer)) {
        *out = This;
        IRpcChannelBuffer_AddRef(This);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mc_addref(IRpcChannelBuffer *This)
{
    MockChan *m = (MockChan *)This;
    LONG prev = InterlockedIncrement(&m->refs) - 1;
    if (prev <= 0 || m->dead) InterlockedIncrement(&g_chan_uaf_hits);
    return (ULONG)(prev + 1);
}
static ULONG WINAPI mc_release(IRpcChannelBuffer *This)
{
    MockChan *m = (MockChan *)This;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) InterlockedExchange(&m->dead, 1);
    else if (r < 0) InterlockedIncrement(&g_chan_neg_hits);
    return (ULONG)(r < 0 ? 0 : r);
}
static HRESULT WINAPI mc_getbuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg, REFIID riid)
{
    MockChan *m = (MockChan *)This;
    (void)riid;
    msg->Buffer = m->buf;
    if (msg->cbBuffer > sizeof(m->buf)) msg->cbBuffer = sizeof(m->buf);
    return S_OK;
}
static HRESULT WINAPI mc_sendrecv(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg, ULONG *st)
{
    (void)This; (void)msg;
    if (st) *st = 0;
    return S_OK;
}
static HRESULT WINAPI mc_freebuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg)
{
    (void)This;
    if (msg) msg->Buffer = NULL;
    return S_OK;
}
static HRESULT WINAPI mc_getdest(IRpcChannelBuffer *This, DWORD *ctx, void **pv)
{
    (void)This;
    if (ctx) *ctx = MSHCTX_INPROC;
    if (pv) *pv = NULL;
    return S_OK;
}
static HRESULT WINAPI mc_isconn(IRpcChannelBuffer *This)
{
    (void)This;
    return S_OK;
}
static IRpcChannelBufferVtbl g_mc_vtbl = {
    mc_qi, mc_addref, mc_release, mc_getbuf, mc_sendrecv, mc_freebuf, mc_getdest, mc_isconn
};

static void *WINAPI dummy_alloc(size_t n) { return malloc(n ? n : 1); }
static void WINAPI dummy_free(void *p) { free(p); }

typedef void (WINAPI *pNdrProxyInitialize)(void *, PRPC_MESSAGE, PMIDL_STUB_MESSAGE, PMIDL_STUB_DESC, unsigned int);
typedef void (WINAPI *pNdrProxyGetBuffer)(void *, PMIDL_STUB_MESSAGE);
typedef void (WINAPI *pNdrProxyFreeBuffer)(void *, PMIDL_STUB_MESSAGE);

typedef struct RaceCtx {
    void *itf;
    MIDL_STUB_DESC desc;
    pNdrProxyInitialize init_fn;
    pNdrProxyFreeBuffer free_fn;
    volatile LONG stop;
    volatile LONG calls;
} RaceCtx;

static DWORD WINAPI chan_reader_thread(void *arg)
{
    RaceCtx *rc = (RaceCtx *)arg;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        RPC_MESSAGE msg;
        MIDL_STUB_MESSAGE sm;
        memset(&msg, 0, sizeof(msg));
        memset(&sm, 0, sizeof(sm));
        rc->init_fn(rc->itf, &msg, &sm, &rc->desc, 3);
        if (sm.pRpcChannelBuffer) {
            InterlockedIncrement(&rc->calls);
            rc->free_fn(rc->itf, &sm);
        }
    }
    return 0;
}

static void test_h11o_1_proxy_channel_uaf(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    pNdrProxyInitialize pInit = (pNdrProxyInitialize)GetProcAddress(rpc, "NdrProxyInitialize");
    pNdrProxyGetBuffer pGetBuf = (pNdrProxyGetBuffer)GetProcAddress(rpc, "NdrProxyGetBuffer");
    pNdrProxyFreeBuffer pFreeBuf = (pNdrProxyFreeBuffer)GetProcAddress(rpc, "NdrProxyFreeBuffer");
    CHECK(pInit && pGetBuf && pFreeBuf, "NdrProxy* exports present");
    if (!pInit || !pGetBuf || !pFreeBuf) return;

    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = NdrDllGetClassObject(&CLSID_H11PS, &IID_IPSFactoryBuffer, (void **)&psf,
                                      g_h11_file_list, &CLSID_H11PS, &g_h11_factory);
    CHECK(hr == S_OK && psf, "NdrDllGetClassObject hr=0x%lx", (unsigned long)hr);
    if (!psf) return;

    IRpcProxyBuffer *proxy = NULL;
    void *itf = NULL;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IH11Test, &proxy, &itf);
    CHECK(hr == S_OK && proxy && itf, "CreateProxy hr=0x%lx", (unsigned long)hr);
    if (!proxy || !itf) { IPSFactoryBuffer_Release(psf); return; }

    /* Deterministic refcount balance across NdrProxyInitialize + NdrProxyGetBuffer + NdrProxyFreeBuffer */
    MockChan ch;
    memset(&ch, 0, sizeof(ch));
    ch.lpVtbl = &g_mc_vtbl;
    ch.refs = 1;
    hr = IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch);
    CHECK(hr == S_OK && ch.refs == 2, "Connect refs=%ld", (long)ch.refs);

    MIDL_STUB_DESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = dummy_alloc;
    desc.pfnFree = dummy_free;

    RPC_MESSAGE msg;
    MIDL_STUB_MESSAGE sm;
    memset(&msg, 0, sizeof(msg));
    memset(&sm, 0, sizeof(sm));
    pInit(itf, &msg, &sm, &desc, 3);
    CHECK(sm.pRpcChannelBuffer == (IRpcChannelBuffer *)&ch, "NdrProxyInitialize got channel");
    CHECK(ch.refs == 3, "NdrProxyInitialize added exactly 1 ref (refs=%ld)", (long)ch.refs);
    sm.BufferLength = 16;
    pGetBuf(itf, &sm);
    CHECK(sm.Buffer == ch.buf, "NdrProxyGetBuffer got buffer");
    CHECK(ch.refs == 3, "NdrProxyGetBuffer did not leak channel ref (refs=%ld)", (long)ch.refs);
    pFreeBuf(itf, &sm);
    CHECK(ch.refs == 2, "NdrProxyFreeBuffer released 1 ref (refs=%ld)", (long)ch.refs);
    IRpcProxyBuffer_Disconnect(proxy);
    CHECK(ch.refs == 1, "Disconnect returned channel refs to 1 (refs=%ld)", (long)ch.refs);

    /* Concurrent Connect/Disconnect vs NdrProxyInitialize race stress */
    g_chan_uaf_hits = 0;
    g_chan_neg_hits = 0;
    RaceCtx rc;
    memset(&rc, 0, sizeof(rc));
    rc.itf = itf;
    rc.desc = desc;
    rc.init_fn = pInit;
    rc.free_fn = pFreeBuf;
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, chan_reader_thread, &rc, 0, NULL);
    th[1] = CreateThread(NULL, 0, chan_reader_thread, &rc, 0, NULL);

    MockChan *pool = (MockChan *)calloc(64, sizeof(MockChan));
    for (int i = 0; i < 4000; i++) {
        MockChan *m = &pool[i & 63];
        /* Wait until any previous reader finished with this ring slot before reusing it */
        int spin = 0;
        while (InterlockedCompareExchange(&m->refs, 0, 0) > 0 && spin++ < 100000) SwitchToThread();
        m->lpVtbl = &g_mc_vtbl;
        m->dead = 0;
        InterlockedExchange(&m->refs, 1);
        IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)m);
        IRpcChannelBuffer_Release((IRpcChannelBuffer *)m); /* proxy holds sole ref */
        if ((i & 3) == 0) SwitchToThread();
        IRpcProxyBuffer_Disconnect(proxy);
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 5000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    free(pool);

    CHECK(g_chan_uaf_hits == 0, "H11O-1 zero channel UAF hits (got %ld, calls=%ld)", (long)g_chan_uaf_hits, (long)rc.calls);
    CHECK(g_chan_neg_hits == 0, "H11O-1 zero negative refcount hits (got %ld)", (long)g_chan_neg_hits);

    IUnknown_Release((IUnknown *)itf);
    IRpcProxyBuffer_Release(proxy);
    IPSFactoryBuffer_Release(psf);
}

/* Mock IPSFactoryBuffer with NULL CreateProxy/CreateStub slots for H11O-4 */
typedef struct BadPsf {
    void **lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
} BadPsf;
static HRESULT WINAPI bpsf_qi(IUnknown *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPSFactoryBuffer)) {
        *out = This;
        InterlockedIncrement(&((BadPsf *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI bpsf_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((BadPsf *)This)->refs); }
static ULONG WINAPI bpsf_release(IUnknown *This)
{
    BadPsf *b = (BadPsf *)This;
    InterlockedIncrement(&b->release_calls);
    return (ULONG)InterlockedDecrement(&b->refs);
}
static void *g_bad_psf_vtbl[5] = {
    (void *)bpsf_qi, (void *)bpsf_addref, (void *)bpsf_release,
    NULL, /* CreateProxy = NULL */
    NULL  /* CreateStub = NULL */
};

static void test_h11o_4_rpcproxy_and_ext_probes(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noaccess) return;

    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = NdrDllGetClassObject(&CLSID_H11PS, &IID_IPSFactoryBuffer, (void **)&psf,
                                      g_h11_file_list, &CLSID_H11PS, &g_h11_factory);
    CHECK(hr == S_OK && psf, "NdrDllGetClassObject");
    if (!psf) { VirtualFree(noaccess, 0, MEM_RELEASE); return; }

    /* 1. CStdStubBuffer_Connect with bad server COM vtable must return E_FAIL without faulting */
    IRpcStubBuffer *stub = NULL;
    hr = IPSFactoryBuffer_CreateStub(psf, &IID_IH11Test, NULL, &stub);
    CHECK(hr == S_OK && stub, "CreateStub(NULL server) hr=0x%lx", (unsigned long)hr);
    if (stub) {
        struct { void *vtbl; } bad_srv = { noaccess };
        hr = IRpcStubBuffer_Connect(stub, (IUnknown *)&bad_srv);
        CHECK(hr == E_FAIL, "CStdStubBuffer_Connect bad server vtbl -> E_FAIL (got 0x%lx)", (unsigned long)hr);

        /* 2. CStdStubBuffer_Invoke custom stub raising SEH under AppCall */
        RPCOLEMESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.iMethod = 3;
        hr = IRpcStubBuffer_Invoke(stub, &msg, NULL);
        CHECK(hr == E_ACCESSDENIED, "CStdStubBuffer_Invoke SEH stub -> E_ACCESSDENIED (got 0x%lx)", (unsigned long)hr);

        /* 3. CStdStubBuffer_Invoke with non-executable stub fn pointer must not jump to NX data */
        msg.iMethod = 4;
        hr = IRpcStubBuffer_Invoke(stub, &msg, NULL);
        CHECK(hr == (HRESULT)0xC0000005u, "CStdStubBuffer_Invoke NX stub fn -> 0xC0000005 (got 0x%lx)", (unsigned long)hr);

        /* 4. CStdStubBuffer_Invoke with PAGE_NOACCESS dispatch entry must not fault in ndr::through_thunk */
        g_h11_dispatch[2] = (PRPC_STUB_FUNCTION)noaccess;
        msg.iMethod = 5;
        hr = IRpcStubBuffer_Invoke(stub, &msg, NULL);
        CHECK(hr == (HRESULT)0xC0000005u, "CStdStubBuffer_Invoke PAGE_NOACCESS stub fn -> 0xC0000005 (got 0x%lx)", (unsigned long)hr);
        g_h11_dispatch[2] = NULL;

        IRpcStubBuffer_Disconnect(stub);
        IRpcStubBuffer_Release(stub);
    }

    /* 4. proxy_connect with bad channel vtable must return E_FAIL without faulting */
    IRpcProxyBuffer *proxy = NULL;
    void *itf = NULL;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IH11Test, &proxy, &itf);
    CHECK(hr == S_OK && proxy && itf, "CreateProxy");
    if (proxy && itf) {
        struct { void *vtbl; } bad_ch = { noaccess };
        hr = IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&bad_ch);
        CHECK(hr == E_FAIL, "proxy_connect bad channel vtbl -> E_FAIL (got 0x%lx)", (unsigned long)hr);
        IUnknown_Release((IUnknown *)itf);
        IRpcProxyBuffer_Release(proxy);
    }
    IPSFactoryBuffer_Release(psf);

    /* 5. NdrpCreateProxy / NdrpCreateStub with bad IPSFactoryBuffer (NULL CreateProxy/CreateStub slots) */
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    typedef HRESULT (WINAPI *pNdrpCreateProxy)(const GUID *, void *, void **, void **);
    typedef HRESULT (WINAPI *pNdrpCreateStub)(const GUID *, void *, void **);
    pNdrpCreateProxy fnCP = (pNdrpCreateProxy)GetProcAddress(rpc, "NdrpCreateProxy");
    pNdrpCreateStub fnCS = (pNdrpCreateStub)GetProcAddress(rpc, "NdrpCreateStub");
    CHECK(fnCP && fnCS, "NdrpCreateProxy/NdrpCreateStub exported");
    if (fnCP && fnCS) {
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        BadPsf bpsf = { g_bad_psf_vtbl, 1, 0 };
        DWORD reg_cookie = 0;
        hr = CoRegisterClassObject(&CLSID_H11BadPS, (IUnknown *)&bpsf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
        CHECK(hr == S_OK, "CoRegisterClassObject bad psf hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            HKEY hk = NULL;
            const WCHAR *key_path = L"Software\\Classes\\Interface\\{6B110003-2222-3333-4455-66778899AABB}\\ProxyStubClsid32";
            const WCHAR *clsid_str = L"{6B110004-2222-3333-4455-66778899AABB}";
            if (RegCreateKeyExW(HKEY_CURRENT_USER, key_path, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_str, (DWORD)(wcslen(clsid_str) + 1) * sizeof(WCHAR));
                RegCloseKey(hk);

                void *out_p = NULL, *out_pv = NULL, *out_s = NULL;
                LONG rel_before = bpsf.release_calls;
                hr = fnCP(&IID_IH11BadPS, NULL, &out_p, &out_pv);
                CHECK(hr == E_FAIL && !out_p && !out_pv, "NdrpCreateProxy NULL slot -> E_FAIL (got 0x%lx)", (unsigned long)hr);
                CHECK(bpsf.release_calls > rel_before, "NdrpCreateProxy released bad psf");

                rel_before = bpsf.release_calls;
                hr = fnCS(&IID_IH11BadPS, NULL, &out_s);
                CHECK(hr == E_FAIL && !out_s, "NdrpCreateStub NULL slot -> E_FAIL (got 0x%lx)", (unsigned long)hr);
                CHECK(bpsf.release_calls > rel_before, "NdrpCreateStub released bad psf");

                RegDeleteKeyW(HKEY_CURRENT_USER, key_path);
                RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\Interface\\{6B110003-2222-3333-4455-66778899AABB}");
            }
            CoRevokeClassObject(reg_cookie);
        }
        CoUninitialize();
    }

    VirtualFree(noaccess, 0, MEM_RELEASE);
}

/* ================================================================== H11O-3, H11O-5, H11O-8, H11O-9: ComDlg */

static volatile LONG g_print_hook_custom_ok = 0;
static volatile LONG g_setup_hook_custom_ok = 0;
static volatile LONG g_cc_hook_ok = 0;
static volatile LONG g_cf_hook_ok = 0;
static volatile LONG g_fr_hook_ok = 0;

static UINT_PTR CALLBACK print_dwlp_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        SetWindowLongPtrW(hdlg, DWLP_USER, (LONG_PTR)0x12345);
        PostMessageW(hdlg, WM_USER + 7, 0, 0);
        return TRUE;
    }
    if (msg == WM_USER + 7) {
        if (GetWindowLongPtrW(hdlg, DWLP_USER) == (LONG_PTR)0x12345)
            InterlockedIncrement(&g_print_hook_custom_ok);
        PostMessageW(hdlg, WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    }
    return FALSE;
}

static UINT_PTR CALLBACK setup_dwlp_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        SetWindowLongPtrW(hdlg, DWLP_USER, (LONG_PTR)0x54321);
        PostMessageW(hdlg, WM_USER + 8, 0, 0);
        return TRUE;
    }
    if (msg == WM_USER + 8) {
        if (GetWindowLongPtrW(hdlg, DWLP_USER) == (LONG_PTR)0x54321)
            InterlockedIncrement(&g_setup_hook_custom_ok);
        PostMessageW(hdlg, WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    }
    return FALSE;
}

static UINT_PTR CALLBACK cc_close_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        InterlockedIncrement(&g_cc_hook_ok);
        PostMessageW(hdlg, WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    }
    return FALSE;
}

static UINT_PTR CALLBACK cf_close_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        InterlockedIncrement(&g_cf_hook_ok);
        PostMessageW(hdlg, WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    }
    return FALSE;
}

static UINT_PTR CALLBACK fr_init_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        InterlockedIncrement(&g_fr_hook_ok);
        return TRUE;
    }
    return FALSE;
}

typedef struct DlgDriverArg {
    const WCHAR *title;
    int check_unicode;
    volatile LONG seen;
    volatile LONG was_unicode;
} DlgDriverArg;

static DWORD WINAPI dlg_cancel_driver(void *arg)
{
    DlgDriverArg *da = (DlgDriverArg *)arg;
    HWND d = NULL;
    for (int i = 0; i < 400 && !(d = FindWindowW(L"#32770", da->title)); i++) Sleep(10);
    if (!d) return 1;
    InterlockedExchange(&da->seen, 1);
    if (da->check_unicode) InterlockedExchange(&da->was_unicode, IsWindowUnicode(d) ? 1 : 0);
    PostMessageW(d, WM_COMMAND, IDCANCEL, 0);
    return 0;
}

static void test_h11o_3_5_8_9_comdlg(void)
{
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    typedef BOOL (WINAPI *pPrintDlgW)(LPPRINTDLGW);
    typedef HRESULT (WINAPI *pPrintDlgExW)(LPPRINTDLGEXW);
    typedef HRESULT (WINAPI *pPrintDlgExA)(LPPRINTDLGEXA);
    typedef BOOL (WINAPI *pPageSetupDlgW)(LPPAGESETUPDLGW);
    typedef BOOL (WINAPI *pChooseColorW)(LPCHOOSECOLORW);
    typedef BOOL (WINAPI *pChooseFontW)(LPCHOOSEFONTW);
    typedef HWND (WINAPI *pFindTextW)(LPFINDREPLACEW);
    pPrintDlgW fnPrintDlgW = (pPrintDlgW)GetProcAddress(cd, "PrintDlgW");
    pPrintDlgExW fnPrintDlgExW = (pPrintDlgExW)GetProcAddress(cd, "PrintDlgExW");
    pPrintDlgExA fnPrintDlgExA = (pPrintDlgExA)GetProcAddress(cd, "PrintDlgExA");
    pPageSetupDlgW fnPageSetupDlgW = (pPageSetupDlgW)GetProcAddress(cd, "PageSetupDlgW");
    pChooseColorW fnChooseColorW = (pChooseColorW)GetProcAddress(cd, "ChooseColorW");
    pChooseFontW fnChooseFontW = (pChooseFontW)GetProcAddress(cd, "ChooseFontW");
    pFindTextW fnFindTextW = (pFindTextW)GetProcAddress(cd, "FindTextW");
    CHECK(fnPrintDlgW && fnPrintDlgExW && fnPrintDlgExA && fnPageSetupDlgW &&
          fnChooseColorW && fnChooseFontW && fnFindTextW, "comdlg32 exports");
    if (!fnPrintDlgW || !fnPrintDlgExW || !fnPrintDlgExA || !fnPageSetupDlgW ||
        !fnChooseColorW || !fnChooseFontW || !fnFindTextW) return;

    HWND owner = CreateWindowW(L"STATIC", L"h11_owner", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL, "CreateWindowW owner");
    if (!owner) return;

    /* H11O-3: PrintDlgW & PageSetupDlgW hooks overwriting DWLP_USER must not corrupt host state */
    {
        PRINTDLGW pd;
        memset(&pd, 0, sizeof(pd));
        pd.lStructSize = sizeof(pd);
        pd.hwndOwner = owner;
        pd.Flags = PD_ENABLEPRINTHOOK;
        pd.lpfnPrintHook = print_dwlp_hook;
        pd.nMinPage = 1; pd.nMaxPage = 5; pd.nFromPage = 1; pd.nToPage = 5; pd.nCopies = 1;
        BOOL r = fnPrintDlgW(&pd);
        CHECK(!r && g_print_hook_custom_ok == 1, "H11O-3 PrintDlgW DWLP_USER safe (r=%d ok=%ld)", r, (long)g_print_hook_custom_ok);

        PAGESETUPDLGW ps;
        memset(&ps, 0, sizeof(ps));
        ps.lStructSize = sizeof(ps);
        ps.hwndOwner = owner;
        ps.Flags = PSD_ENABLEPAGESETUPHOOK | PSD_INHUNDREDTHSOFMILLIMETERS;
        ps.lpfnPageSetupHook = setup_dwlp_hook;
        r = fnPageSetupDlgW(&ps);
        CHECK(!r && g_setup_hook_custom_ok == 1, "H11O-3 PageSetupDlgW DWLP_USER safe (r=%d ok=%ld)", r, (long)g_setup_hook_custom_ok);
    }

    /* H11O-5: PrintDlgExW huge nPageRanges and unprobed lpPageRanges */
    {
        PRINTPAGERANGE one = { 1, 1 };
        PRINTDLGEXW px;
        memset(&px, 0, sizeof(px));
        px.lStructSize = sizeof(px);
        px.hwndOwner = owner;
        px.nMinPage = 1; px.nMaxPage = 10; px.nCopies = 1;
        px.nStartPage = START_PAGE_GENERAL;
        px.nMaxPageRanges = 0x10000000u;
        px.nPageRanges = 0x10000000u;
        px.lpPageRanges = &one;
        HRESULT hr = fnPrintDlgExW(&px);
        CHECK(hr == E_INVALIDARG, "H11O-5 PrintDlgExW huge nPageRanges -> E_INVALIDARG (got 0x%lx)", (unsigned long)hr);

        void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (noaccess) {
            px.nMaxPageRanges = 4;
            px.nPageRanges = 1;
            px.lpPageRanges = (LPPRINTPAGERANGE)noaccess;
            hr = fnPrintDlgExW(&px);
            CHECK(hr == E_INVALIDARG, "H11O-5 PrintDlgExW PAGE_NOACCESS lpPageRanges -> E_INVALIDARG (got 0x%lx)", (unsigned long)hr);
            VirtualFree(noaccess, 0, MEM_RELEASE);
        }
    }

    /* H11O-9a: PrintDlgExA must create an ANSI dialog (IsWindowUnicode == FALSE) */
    {
        PRINTPAGERANGE one = { 1, 1 };
        PRINTDLGEXA pxa;
        memset(&pxa, 0, sizeof(pxa));
        pxa.lStructSize = sizeof(pxa);
        pxa.hwndOwner = owner;
        pxa.nMinPage = 1; pxa.nMaxPage = 5; pxa.nCopies = 1;
        pxa.nStartPage = START_PAGE_GENERAL;
        pxa.nMaxPageRanges = 1; pxa.nPageRanges = 1; pxa.lpPageRanges = &one;
        DlgDriverArg da = { L"Print", 1, 0, -1 };
        HANDLE th = CreateThread(NULL, 0, dlg_cancel_driver, &da, 0, NULL);
        HRESULT hr = fnPrintDlgExA(&pxa);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(hr == S_OK && da.seen == 1, "PrintDlgExA ran (hr=0x%lx seen=%ld)", (unsigned long)hr, (long)da.seen);
        CHECK(da.was_unicode == 0, "H11O-9 PrintDlgExA dialog is ANSI (IsWindowUnicode=%ld)", (long)da.was_unicode);
    }

    /* H11O-9b + H11O-8: ComDlg hooks with executable hooks and non-executable NX pointers */
    {
        static BYTE nx_hook_buf[64] = { 0xC3 };
        DWORD cust[16] = { 0 };
        CHOOSECOLORW cc;
        memset(&cc, 0, sizeof(cc));
        cc.lStructSize = sizeof(cc);
        cc.hwndOwner = owner;
        cc.lpCustColors = cust;
        cc.Flags = CC_ENABLEHOOK;
        cc.lpfnHook = cc_close_hook;
        CHECK(!fnChooseColorW(&cc) && g_cc_hook_ok == 1, "ChooseColorW hook ran");

        cc.lpfnHook = (LPCCHOOKPROC)(void *)nx_hook_buf;
        DlgDriverArg da_cc = { L"Color", 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, dlg_cancel_driver, &da_cc, 0, NULL);
        CHECK(!fnChooseColorW(&cc) && da_cc.seen == 1, "H11O-9 ChooseColorW NX hook skipped safely");
        WaitForSingleObject(th, 5000); CloseHandle(th);

        LOGFONTW lf;
        memset(&lf, 0, sizeof(lf));
        CHOOSEFONTW cf;
        memset(&cf, 0, sizeof(cf));
        cf.lStructSize = sizeof(cf);
        cf.hwndOwner = owner;
        cf.lpLogFont = &lf;
        cf.Flags = CF_SCREENFONTS | CF_ENABLEHOOK;
        cf.lpfnHook = cf_close_hook;
        CHECK(!fnChooseFontW(&cf) && g_cf_hook_ok == 1, "ChooseFontW hook ran");

        cf.lpfnHook = (LPCFHOOKPROC)(void *)nx_hook_buf;
        DlgDriverArg da_cf = { L"Font", 0, 0, 0 };
        th = CreateThread(NULL, 0, dlg_cancel_driver, &da_cf, 0, NULL);
        CHECK(!fnChooseFontW(&cf) && da_cf.seen == 1, "H11O-9 ChooseFontW NX hook skipped safely");
        WaitForSingleObject(th, 5000); CloseHandle(th);

        WCHAR find_buf[32] = L"abc";
        FINDREPLACEW fr;
        memset(&fr, 0, sizeof(fr));
        fr.lStructSize = sizeof(fr);
        fr.hwndOwner = owner;
        fr.Flags = FR_ENABLEHOOK;
        fr.lpstrFindWhat = find_buf;
        fr.wFindWhatLen = 32;
        fr.lpfnHook = fr_init_hook;
        HWND hfr = fnFindTextW(&fr);
        CHECK(hfr != NULL && g_fr_hook_ok == 1, "H11O-8/9 FindTextW hook ran");
        if (hfr) DestroyWindow(hfr);

        fr.lpfnHook = (LPFRHOOKPROC)(void *)nx_hook_buf;
        hfr = fnFindTextW(&fr);
        CHECK(hfr != NULL, "H11O-9 FindTextW NX hook skipped safely");
        if (hfr) DestroyWindow(hfr);

        PRINTDLGW pd;
        memset(&pd, 0, sizeof(pd));
        pd.lStructSize = sizeof(pd);
        pd.hwndOwner = owner;
        pd.Flags = PD_ENABLEPRINTHOOK;
        pd.lpfnPrintHook = (LPPRINTHOOKPROC)(void *)nx_hook_buf;
        pd.nMinPage = 1; pd.nMaxPage = 5; pd.nFromPage = 1; pd.nToPage = 5; pd.nCopies = 1;
        DlgDriverArg da_pr = { L"Print", 0, 0, 0 };
        th = CreateThread(NULL, 0, dlg_cancel_driver, &da_pr, 0, NULL);
        CHECK(!fnPrintDlgW(&pd) && da_pr.seen == 1, "H11O-9 PrintDlgW NX hook skipped safely");
        WaitForSingleObject(th, 5000); CloseHandle(th);
    }

    DestroyWindow(owner);
}

/* ================================================================== H11O-7: Off-lock RPC guest memory */

static DWORD WINAPI uuid_seq_worker(void *arg)
{
    volatile LONG *ok = (volatile LONG *)arg;
    for (int i = 0; i < 64; i++) {
        UUID u;
        memset(&u, 0, sizeof(u));
        RPC_STATUS st = UuidCreateSequential(&u);
        if ((st == RPC_S_OK || st == RPC_S_UUID_LOCAL_ONLY) &&
            ((u.Data3 & 0xF000) == 0x1000) &&
            ((u.Data4[0] & 0xC0) == 0x80)) {
            InterlockedIncrement(ok);
        }
    }
    return 0;
}

/* Hardware data breakpoint helper to prove guest memory is NOT touched while holding a host lock */
static DWORD g_main_tid;
static void *g_watch_page;
static volatile LONG g_bp_hits;
static volatile LONG g_bp_protect_on_hit;

static LONG CALLBACK h11_bp_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP && g_watch_page) {
        LONG h = InterlockedIncrement(&g_bp_hits);
        if (h == g_bp_protect_on_hit) {
            DWORD oldp = 0;
            VirtualProtect(g_watch_page, 4096, PAGE_NOACCESS, &oldp);
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void arm_bp(void *addr, void *page, LONG protect_hit)
{
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    g_watch_page = page;
    g_bp_hits = 0;
    g_bp_protect_on_hit = protect_hit;
    c.Dr0 = (ULONG_PTR)addr;
    c.Dr7 = 1u | (3u << 16); /* local Dr0, R/W, 1 byte */
    CHECK(SetThreadContext(GetCurrentThread(), &c), "SetThreadContext arm_bp");
}

static void disarm_bp(void)
{
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    g_watch_page = NULL;
    g_bp_protect_on_hit = 0;
    CHECK(SetThreadContext(GetCurrentThread(), &c), "SetThreadContext disarm_bp");
}

static void test_h11o_7_rpc_offlock(void)
{
    /* 1. UuidCreateSequential concurrent sanity */
    volatile LONG seq_ok = 0;
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, uuid_seq_worker, (void *)&seq_ok, 0, NULL);
    th[1] = CreateThread(NULL, 0, uuid_seq_worker, (void *)&seq_ok, 0, NULL);
    WaitForMultipleObjects(2, th, TRUE, 5000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    CHECK(seq_ok == 128, "UuidCreateSequential 2x64 valid v1 UUIDs (got %ld)", (long)seq_ok);

    /* 2. RpcError* + RpcObjectInqType + I_RpcServerAllocateIpPort + I_RpcSetDCOMAppId + I_RpcRequestMutex */
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    typedef RPC_STATUS (WINAPI *pAddRec)(RPC_EXTENDED_ERROR_INFO *);
    typedef RPC_STATUS (WINAPI *pStart)(RPC_ERROR_ENUM_HANDLE *);
    typedef RPC_STATUS (WINAPI *pNum)(RPC_ERROR_ENUM_HANDLE *, int *);
    typedef RPC_STATUS (WINAPI *pNext)(RPC_ERROR_ENUM_HANDLE *, BOOL, RPC_EXTENDED_ERROR_INFO *);
    typedef RPC_STATUS (WINAPI *pReset)(RPC_ERROR_ENUM_HANDLE *);
    typedef RPC_STATUS (WINAPI *pSave)(RPC_ERROR_ENUM_HANDLE *, PVOID *, size_t *);
    typedef RPC_STATUS (WINAPI *pEnd)(RPC_ERROR_ENUM_HANDLE *);
    typedef RPC_STATUS (WINAPI *pAllocPort)(DWORD, USHORT *);
    typedef RPC_STATUS (WINAPI *pSetAppId)(const GUID *);
    typedef void (WINAPI *pReqMu)(void **);
    typedef void (WINAPI *pClrMu)(void *);
    typedef void (WINAPI *pDelMu)(void *);

    pAddRec fnAdd = (pAddRec)GetProcAddress(rpc, "RpcErrorAddRecord");
    pStart fnStart = (pStart)GetProcAddress(rpc, "RpcErrorStartEnumeration");
    pNum fnNum = (pNum)GetProcAddress(rpc, "RpcErrorNumberOfRecords");
    pNext fnNext = (pNext)GetProcAddress(rpc, "RpcErrorGetNextRecord");
    pReset fnReset = (pReset)GetProcAddress(rpc, "RpcErrorResetEnumeration");
    pSave fnSave = (pSave)GetProcAddress(rpc, "RpcErrorSaveErrorInfo");
    pEnd fnEnd = (pEnd)GetProcAddress(rpc, "RpcErrorEndEnumeration");
    pAllocPort fnPort = (pAllocPort)GetProcAddress(rpc, "I_RpcServerAllocateIpPort");
    pSetAppId fnAppId = (pSetAppId)GetProcAddress(rpc, "I_RpcSetDCOMAppId");
    pReqMu fnReqMu = (pReqMu)GetProcAddress(rpc, "I_RpcRequestMutex");
    pClrMu fnClrMu = (pClrMu)GetProcAddress(rpc, "I_RpcClearMutex");
    pDelMu fnDelMu = (pDelMu)GetProcAddress(rpc, "I_RpcDeleteMutex");
    CHECK(fnAdd && fnStart && fnNum && fnNext && fnReset && fnSave && fnEnd, "RpcError* exports");
    if (!fnAdd || !fnStart || !fnNum || !fnNext || !fnReset || !fnSave || !fnEnd) return;

    RPC_EXTENDED_ERROR_INFO ei;
    memset(&ei, 0, sizeof(ei));
    ei.Version = RPC_EEINFO_VERSION;
    ei.GeneratingComponent = 7;
    ei.Status = 1722;
    ei.DetectionLocation = 42;
    CHECK(fnAdd(&ei) == RPC_S_OK, "RpcErrorAddRecord");

    /* Allocate enum handle on its own page so Dr0 can deterministically check single off-lock snapshot */
    RPC_ERROR_ENUM_HANDLE *eh = (RPC_ERROR_ENUM_HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(eh != NULL, "VirtualAlloc enum handle page");
    if (!eh) return;
    CHECK(fnStart(eh) == RPC_S_OK, "RpcErrorStartEnumeration");

    /* Deterministic H11O-7 proof: on golden, RpcErrorNumberOfRecords reads eh->Head BEFORE lock (hit 1),
     * then reads eh->Head AGAIN under g_rpc_ext_lock (hit 2). Setting PAGE_NOACCESS on hit 1 triggers
     * tt_host_fault_fatal on golden! After fix, eh is snapshotted once before locking -> hit 1 only, succeeds! */
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, h11_bp_veh);
    int count = -1;
    void *last_head_byte = (char *)&eh->Head + sizeof(eh->Head) - 1;
    arm_bp(last_head_byte, eh, 1);
    RPC_STATUS st = fnNum(eh, &count);
    disarm_bp();
    DWORD oldp = 0;
    VirtualProtect(eh, 4096, PAGE_READWRITE, &oldp);
    CHECK(st == RPC_S_OK && count >= 1, "H11O-7 RpcErrorNumberOfRecords single off-lock snapshot (st=%ld cnt=%d hits=%ld)",
          (long)st, count, (long)g_bp_hits);
    CHECK(g_bp_hits == 1, "H11O-7 eh->Head read once (hits=%ld)", (long)g_bp_hits);

    /* Same check on RpcErrorGetNextRecord */
    RPC_EXTENDED_ERROR_INFO out_ei;
    memset(&out_ei, 0, sizeof(out_ei));
    out_ei.Version = RPC_EEINFO_VERSION;
    arm_bp(last_head_byte, eh, 1);
    st = fnNext(eh, FALSE, &out_ei);
    disarm_bp();
    VirtualProtect(eh, 4096, PAGE_READWRITE, &oldp);
    CHECK(st == RPC_S_OK && out_ei.Status == 1722 && g_bp_hits == 1, "H11O-7 RpcErrorGetNextRecord single snapshot (st=%ld hits=%ld)",
          (long)st, (long)g_bp_hits);

    /* RpcErrorResetEnumeration, RpcErrorSaveErrorInfo, RpcErrorEndEnumeration */
    CHECK(fnReset(eh) == RPC_S_OK, "RpcErrorResetEnumeration");
    PVOID blob = NULL;
    size_t blob_sz = 0;
    arm_bp(last_head_byte, eh, 1);
    st = fnSave(eh, &blob, &blob_sz);
    disarm_bp();
    VirtualProtect(eh, 4096, PAGE_READWRITE, &oldp);
    CHECK(st == RPC_S_OK && blob && blob_sz > 0 && g_bp_hits == 1, "H11O-7 RpcErrorSaveErrorInfo single snapshot (st=%ld hits=%ld)",
          (long)st, (long)g_bp_hits);
    if (blob) HeapFree(GetProcessHeap(), 0, blob);
    CHECK(fnEnd(eh) == RPC_S_OK, "RpcErrorEndEnumeration");

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(eh, 0, MEM_RELEASE);

    /* Sibling off-lock APIs sanity */
    GUID o1 = { 0x11112222, 0x3333, 0x4444, { 1,2,3,4,5,6,7,8 } };
    GUID t1 = { 0x55556666, 0x7777, 0x8888, { 8,7,6,5,4,3,2,1 } };
    GUID t_out;
    memset(&t_out, 0, sizeof(t_out));
    CHECK(RpcObjectSetType(&o1, &t1) == RPC_S_OK, "RpcObjectSetType");
    CHECK(RpcObjectInqType(&o1, &t_out) == RPC_S_OK && IsEqualGUID(&t_out, &t1), "RpcObjectInqType");
    if (fnPort) {
        USHORT p1 = 0, p2 = 0;
        CHECK(fnPort(0, &p1) == RPC_S_OK && fnPort(0, &p2) == RPC_S_OK && p1 != p2, "I_RpcServerAllocateIpPort");
    }
    if (fnAppId) {
        CHECK(fnAppId(&o1) == RPC_S_OK, "I_RpcSetDCOMAppId");
    }
    if (fnReqMu && fnClrMu && fnDelMu) {
        void *mu = NULL;
        fnReqMu(&mu);
        CHECK(mu != NULL, "I_RpcRequestMutex allocated");
        if (mu) { fnClrMu(mu); fnDelMu(mu); }
    }
}

int main(void)
{
    test_h11o_1_proxy_channel_uaf();
    test_h11o_4_rpcproxy_and_ext_probes();
    test_h11o_3_5_8_9_comdlg();
    test_h11o_7_rpc_offlock();

    if (g_fails) {
        printf("TEST_H11_W1D_RPC_DLG_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H11_W1D_RPC_DLG_1440 OK\n");
    return 0;
}
