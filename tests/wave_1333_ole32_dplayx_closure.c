/*
 * Wave 1333 regression test: Win11 10.0.26100 closure of ole32 (compobj, ole2, marshal) & dplayx.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kIidIExternalConnection = { 0x00000019, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIidIRemUnknown         = { 0x00000131, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kClsidStdMarshal        = { 0x00000017, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kClsidDirectPlay        = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d,0x97,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID kIidDirectPlay4A        = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kClsidDirectPlayLobby   = { 0x2fe8f810, 0xb2a5, 0x11d0, { 0xa7,0x87,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kIidDirectPlayLobby3A   = { 0x2db72491, 0x652c, 0x11d1, { 0xa7,0xa8,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kDpspTcpIp              = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID kDpaidInet              = { 0xc4a54da0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };

/* ---- Tracked test IClassFactory + IExternalConnection ---- */
static LONG g_locks = 0;
static DWORD g_extconns = 0;
static BOOL g_last_rel_closes = FALSE;
static BOOL g_enable_ec = TRUE;

typedef struct {
    IExternalConnectionVtbl *lpVtbl;
} TestEC;

static HRESULT WINAPI ec_qi(IExternalConnection *This, REFIID riid, void **ppv)
{
    (void)This; (void)riid; *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ec_addref(IExternalConnection *This) { (void)This; return 2; }
static ULONG WINAPI ec_release(IExternalConnection *This) { (void)This; return 1; }
static DWORD WINAPI ec_addconn(IExternalConnection *This, DWORD ext, DWORD res)
{
    (void)This; (void)ext; (void)res;
    return ++g_extconns;
}
static DWORD WINAPI ec_relconn(IExternalConnection *This, DWORD ext, DWORD res, BOOL last)
{
    (void)This; (void)ext; (void)res;
    g_last_rel_closes = last;
    return --g_extconns;
}
static IExternalConnectionVtbl g_ec_vtbl = { ec_qi, ec_addref, ec_release, ec_addconn, ec_relconn };
static TestEC g_ec = { &g_ec_vtbl };

static HRESULT WINAPI unk_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = This; IUnknown_AddRef(This); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI unk_addref(IUnknown *This) { (void)This; InterlockedIncrement(&g_locks); return 2; }
static ULONG WINAPI unk_release(IUnknown *This) { (void)This; InterlockedDecrement(&g_locks); return 1; }
static IUnknownVtbl g_unk_vtbl = { unk_qi, unk_addref, unk_release };
static IUnknown g_unk = { &g_unk_vtbl };

static HRESULT WINAPI cf_qi(IClassFactory *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory) || IsEqualIID(riid, &kIidIRemUnknown)) {
        *ppv = This; IClassFactory_AddRef(This); return S_OK;
    }
    if (g_enable_ec && IsEqualIID(riid, &kIidIExternalConnection)) {
        *ppv = &g_ec; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *This) { (void)This; InterlockedIncrement(&g_locks); return 2; }
static ULONG WINAPI cf_release(IClassFactory *This) { (void)This; InterlockedDecrement(&g_locks); return 1; }
static HRESULT WINAPI cf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)This;
    if (outer) return CLASS_E_NOAGGREGATION;
    return IUnknown_QueryInterface(&g_unk, riid, ppv);
}
static HRESULT WINAPI cf_lock(IClassFactory *This, BOOL lock) { (void)This; (void)lock; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory g_cf = { &g_cf_vtbl };

/* ---- Test IMessageFilter ---- */
static int g_mf_calls = 0;
static DWORD g_mf_type = 99;
static HRESULT WINAPI mf_qi(IMessageFilter *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMessageFilter)) { *ppv = This; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mf_addref(IMessageFilter *This) { (void)This; return 2; }
static ULONG WINAPI mf_release(IMessageFilter *This) { (void)This; return 1; }
static DWORD WINAPI mf_handle(IMessageFilter *This, DWORD ct, HTASK caller, DWORD tc, LPINTERFACEINFO info)
{
    (void)This; (void)caller; (void)tc; (void)info;
    g_mf_type = ct;
    int n = g_mf_calls++;
    if (n == 0) return SERVERCALL_REJECTED;
    if (n == 1) return SERVERCALL_RETRYLATER;
    return SERVERCALL_ISHANDLED;
}
static DWORD WINAPI mf_retry(IMessageFilter *This, HTASK callee, DWORD tc, DWORD rej)
{
    (void)This; (void)callee; (void)tc; (void)rej;
    return 0;
}
static DWORD WINAPI mf_pending(IMessageFilter *This, HTASK callee, DWORD tc, DWORD pt)
{
    (void)This; (void)callee; (void)tc; (void)pt;
    return PENDINGMSG_WAITNOPROCESS;
}
static IMessageFilterVtbl g_mf_vtbl = { mf_qi, mf_addref, mf_release, mf_handle, mf_retry, mf_pending };
static IMessageFilter g_mf = { &g_mf_vtbl };

/* ---- Host STA thread for cross-apartment marshal tests ---- */
typedef struct {
    IStream *stm;
    DWORD flags;
    BOOL with_mf;
    HANDLE ready;
    HANDLE stop;
} HostArgs;

static DWORD WINAPI host_sta_thread(LPVOID p)
{
    HostArgs *a = (HostArgs *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (a->with_mf) CoRegisterMessageFilter(&g_mf, NULL);
    CoMarshalInterface(a->stm, &IID_IClassFactory, (IUnknown *)&g_cf, MSHCTX_INPROC, NULL, a->flags);
    SetEvent(a->ready);
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &a->stop, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
    }
    CoUninitialize();
    return 0;
}

static DWORD WINAPI wrong_thread_proc(LPVOID p)
{
    IClassFactory *proxy = (IClassFactory *)p;
    IUnknown *u = NULL;
    HRESULT hr = IClassFactory_CreateInstance(proxy, NULL, &IID_IUnknown, (void **)&u);
    CHECK(hr == CO_E_NOTINITIALIZED, "uninit CreateInstance got 0x%08lx", (unsigned long)hr);
    hr = IClassFactory_QueryInterface(proxy, &IID_IStream, (void **)&u);
    CHECK(hr == RPC_E_WRONG_THREAD, "uninit QI got 0x%08lx", (unsigned long)hr);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    hr = IClassFactory_CreateInstance(proxy, NULL, &IID_IUnknown, (void **)&u);
    CHECK(hr == RPC_E_WRONG_THREAD, "wrong STA CreateInstance got 0x%08lx", (unsigned long)hr);
    hr = IClassFactory_QueryInterface(proxy, &IID_IStream, (void **)&u);
    CHECK(hr == RPC_E_WRONG_THREAD, "wrong STA QI got 0x%08lx", (unsigned long)hr);
    CoUninitialize();
    return 0;
}

/* ---- 1. ole32:compobj tests ---- */
static void test_compobj(void)
{
    IMessageFilter *prev = NULL;
    HRESULT hr = CoRegisterMessageFilter(NULL, &prev);
    CHECK(hr == (HRESULT)0x80004021 /* CO_E_NOT_SUPPORTED */, "uninit CoRegisterMessageFilter hr=0x%08lx", (unsigned long)hr);

    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK, "CoInitializeEx MTA hr=0x%08lx", (unsigned long)hr);
    hr = CoRegisterMessageFilter(NULL, &prev);
    CHECK(hr == (HRESULT)0x80004021, "MTA CoRegisterMessageFilter hr=0x%08lx", (unsigned long)hr);
    CoUninitialize();

    /* OleInitialize across CoUninitialize returns S_FALSE on re-entry */
    hr = OleInitialize(NULL);
    CHECK(hr == S_OK, "OleInitialize 1 hr=0x%08lx", (unsigned long)hr);
    CoUninitialize();
    hr = OleInitialize(NULL);
    CHECK(hr == S_FALSE, "OleInitialize after CoUninitialize hr=0x%08lx", (unsigned long)hr);
    OleUninitialize();
    OleUninitialize();
}

/* ---- 2. ole32:ole2 tests ---- */
static void test_ole2(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IOleCache *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_Picture_Metafile, &IID_IOleCache, (void **)&cache);
    CHECK(hr == S_OK && cache != NULL, "CreateDataCache hr=0x%08lx", (unsigned long)hr);
    if (cache) {
        FORMATETC fe = { 0, NULL, DVASPECT_ICON, -1, TYMED_MFPICT };
        DWORD conn = 0;
        hr = IOleCache_Cache(cache, &fe, 0, &conn);
        CHECK(hr == S_OK && conn != 0, "Cache(cf=0, ICON) hr=0x%08lx", (unsigned long)hr);
        IOleCache_Release(cache);
    }

    CLSID out_clsid = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
    IStorage *stg = NULL;
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        hr = OleDoAutoConvert(stg, &out_clsid);
        CHECK(FAILED(hr) && IsEqualCLSID(&out_clsid, &CLSID_NULL), "OleDoAutoConvert zeroes out_clsid hr=0x%08lx", (unsigned long)hr);
        /* Review #6: unwritable clsid_new must return E_INVALIDARG without faulting */
        hr = OleDoAutoConvert(stg, (CLSID *)(uintptr_t)0x1000);
        CHECK(hr == E_INVALIDARG, "OleDoAutoConvert unwritable out hr=0x%08lx", (unsigned long)hr);
        IStorage_Release(stg);
    }

    /* Review #5: DataCache static EMF Save -> DiscardCache -> GetData demand-reload from CONTENTS */
    {
        static const CLSID kClsidPicEmf = { 0x00000319, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
        IOleCache2 *c2 = NULL;
        IStorage *estg = NULL;
        hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &estg);
        CHECK(hr == S_OK && estg != NULL, "EMF StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
        hr = CreateDataCache(NULL, &kClsidPicEmf, &IID_IOleCache2, (void **)&c2);
        CHECK(hr == S_OK && c2 != NULL, "CreateDataCache static EMF hr=0x%08lx", (unsigned long)hr);
        if (c2 && estg) {
            IPersistStorage *ps = NULL;
            IDataObject *dobj = NULL;
            IOleCache2_QueryInterface(c2, &IID_IPersistStorage, (void **)&ps);
            IOleCache2_QueryInterface(c2, &IID_IDataObject, (void **)&dobj);
            CHECK(ps != NULL && dobj != NULL, "static EMF QI ps/dobj");
            if (ps && dobj) {
                HDC hdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
                MoveToEx(hdc, 0, 0, NULL);
                LineTo(hdc, 20, 20);
                HENHMETAFILE hemf = CloseEnhMetaFile(hdc);
                CHECK(hemf != NULL, "CreateEnhMetaFile");
                if (hemf) {
                    hr = IPersistStorage_InitNew(ps, estg);
                    CHECK(hr == S_OK, "static EMF InitNew hr=0x%08lx", (unsigned long)hr);
                    FORMATETC fe = { CF_ENHMETAFILE, NULL, DVASPECT_CONTENT, -1, TYMED_ENHMF };
                    STGMEDIUM sm;
                    memset(&sm, 0, sizeof(sm));
                    sm.tymed = TYMED_ENHMF;
                    sm.hEnhMetaFile = hemf;
                    hr = IOleCache2_SetData(c2, &fe, &sm, TRUE);
                    CHECK(hr == S_OK, "static EMF SetData hr=0x%08lx", (unsigned long)hr);
                    hr = IPersistStorage_Save(ps, estg, TRUE);
                    CHECK(hr == S_OK, "static EMF Save hr=0x%08lx", (unsigned long)hr);
                    hr = IPersistStorage_SaveCompleted(ps, NULL);
                    CHECK(hr == S_OK, "static EMF SaveCompleted hr=0x%08lx", (unsigned long)hr);
                    hr = IOleCache2_DiscardCache(c2, DISCARDCACHE_NOSAVE);
                    CHECK(hr == S_OK, "static EMF DiscardCache hr=0x%08lx", (unsigned long)hr);
                    STGMEDIUM out_m;
                    memset(&out_m, 0, sizeof(out_m));
                    hr = IDataObject_GetData(dobj, &fe, &out_m);
                    CHECK(hr == S_OK && out_m.tymed == TYMED_ENHMF && out_m.hEnhMetaFile != NULL,
                          "static EMF reload GetData hr=0x%08lx tymed=%lu", (unsigned long)hr, (unsigned long)out_m.tymed);
                    if (hr == S_OK) ReleaseStgMedium(&out_m);
                }
            }
            if (dobj) IDataObject_Release(dobj);
            if (ps) IPersistStorage_Release(ps);
        }
        if (c2) IOleCache2_Release(c2);
        if (estg) IStorage_Release(estg);
    }

    IOleObject *defh = NULL;
    static const GUID kUnregClsid = { 0xDEADBEEF, 0x1333, 0x4333, { 0x80,1,2,3,4,5,6,7 } };
    hr = OleCreateDefaultHandler(&kUnregClsid, NULL, &IID_IOleObject, (void **)&defh);
    CHECK(hr == S_OK && defh != NULL, "OleCreateDefaultHandler hr=0x%08lx", (unsigned long)hr);
    if (defh) {
        LPOLESTR ut = NULL;
        hr = IOleObject_GetUserType(defh, USERCLASSTYPE_FULL, &ut);
        CHECK(hr == S_OK && ut && wcscmp(ut, L"Unknown") == 0, "DefaultHandler GetUserType fallback hr=0x%08lx", (unsigned long)hr);
        if (ut) CoTaskMemFree(ut);
        IOleObject_Release(defh);
    }
    CoUninitialize();
}

/* ---- 3. ole32:marshal tests ---- */
static void test_marshal(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    LARGE_INTEGER zero = { { 0, 0 } };

    /* 3a. OBJREF_STANDARD wire layout & CoGetMarshalSizeMax parity */
    IMarshal *stdm = NULL;
    HRESULT hr = CoGetStandardMarshal(&IID_IUnknown, &g_unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &stdm);
    CHECK(hr == S_OK && stdm, "CoGetStandardMarshal hr=0x%08lx", (unsigned long)hr);
    if (stdm) {
        DWORD sz1 = 0, sz2 = 0;
        IMarshal_GetMarshalSizeMax(stdm, &IID_IUnknown, &g_unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sz1);
        CoGetMarshalSizeMax(&sz2, &IID_IUnknown, &g_unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(sz1 == sz2 && sz1 == 216, "GetMarshalSizeMax std=%lu co=%lu", (unsigned long)sz1, (unsigned long)sz2);

        IStream *st = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &st);
        hr = IMarshal_MarshalInterface(stdm, st, &IID_IUnknown, &g_unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(hr == S_OK, "StdMarshal::MarshalInterface hr=0x%08lx", (unsigned long)hr);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        BYTE buf[68] = { 0 };
        ULONG got = 0;
        IStream_Read(st, buf, 68, &got);
        DWORD sig = 0, flags = 0, cpubs = 0;
        memcpy(&sig, buf, 4);
        memcpy(&flags, buf + 4, 4);
        memcpy(&cpubs, buf + 28, 4);
        CHECK(got == 68 && sig == 0x574F454Du && flags == 1u && cpubs == 5u,
              "OBJREF_STANDARD got=%lu sig=0x%08lx flags=%lu cpub=%lu", (unsigned long)got, (unsigned long)sig, (unsigned long)flags, (unsigned long)cpubs);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        CoReleaseMarshalData(st);
        IStream_Release(st);
        IMarshal_Release(stdm);
    }

    /* 3b. CoLockObjectExternal + IExternalConnection + CoDisconnectObject */
    g_locks = 0; g_extconns = 0; g_last_rel_closes = FALSE; g_enable_ec = TRUE;
    CoLockObjectExternal((IUnknown *)&g_cf, TRUE, TRUE);
    CHECK(g_locks > 0 && g_extconns == 1, "LockExternal lock locks=%ld ec=%lu", (long)g_locks, (unsigned long)g_extconns);
    CoDisconnectObject((IUnknown *)&g_cf, 0);
    CHECK(g_locks == 0 && g_extconns == 1, "DisconnectObject drops locks without ReleaseConnection locks=%ld ec=%lu", (long)g_locks, (unsigned long)g_extconns);
    g_extconns = 0;

    CoLockObjectExternal((IUnknown *)&g_cf, TRUE, FALSE);
    CoLockObjectExternal((IUnknown *)&g_cf, FALSE, FALSE);
    CHECK(g_locks == 0 && g_extconns == 0 && g_last_rel_closes == FALSE,
          "LockExternal unlock(FALSE) locks=%ld ec=%lu lrc=%d", (long)g_locks, (unsigned long)g_extconns, g_last_rel_closes);

    /* 3c. Cross-apartment proxy: wrong thread, IRemUnknown, IMessageFilter, server STA shutdown */
    g_locks = 0; g_extconns = 0; g_mf_calls = 0;
    HostArgs ha = { NULL, MSHLFLAGS_NORMAL, TRUE, CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
    CreateStreamOnHGlobal(NULL, TRUE, &ha.stm);
    HANDLE th = CreateThread(NULL, 0, host_sta_thread, &ha, 0, NULL);
    WaitForSingleObject(ha.ready, 5000);
    IStream_Seek(ha.stm, zero, STREAM_SEEK_SET, NULL);

    IClassFactory *proxy = NULL;
    hr = CoUnmarshalInterface(ha.stm, &IID_IClassFactory, (void **)&proxy);
    CHECK(hr == S_OK && proxy, "cross-apt CoUnmarshalInterface hr=0x%08lx", (unsigned long)hr);
    if (proxy) {
        IUnknown *rem = NULL;
        hr = IClassFactory_QueryInterface(proxy, &kIidIRemUnknown, (void **)&rem);
        CHECK(hr == E_NOINTERFACE && !rem, "proxy QI IRemUnknown must fail Win11 hr=0x%08lx", (unsigned long)hr);

        /* Review #7: CoGetMarshalSizeMax on standard proxy must be 216 (no double +88 custom header) */
        ULONG psz = 0;
        hr = CoGetMarshalSizeMax(&psz, &IID_IClassFactory, (IUnknown *)proxy, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(hr == S_OK && psz == 216, "CoGetMarshalSizeMax(proxy) hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)psz);

        /* Wrong-thread checks */
        HANDLE wt = CreateThread(NULL, 0, wrong_thread_proc, proxy, 0, NULL);
        WaitForSingleObject(wt, 5000);
        CloseHandle(wt);

        /* IMessageFilter SERVERCALL_REJECTED -> RPC_E_CALL_REJECTED, then RetryRejectedCall -> S_OK */
        IUnknown *obj = NULL;
        hr = IClassFactory_CreateInstance(proxy, NULL, &IID_IUnknown, (void **)&obj);
        CHECK(hr == RPC_E_CALL_REJECTED, "server mf reject hr=0x%08lx", (unsigned long)hr);
        CHECK(g_mf_type == 1 /* CALLTYPE_TOPLEVEL (CONST-6: 0) */, "HandleInComingCall call type %lu", (unsigned long)g_mf_type);
        CoRegisterMessageFilter(&g_mf, NULL);
        hr = IClassFactory_CreateInstance(proxy, NULL, &IID_IUnknown, (void **)&obj);
        CHECK(hr == S_OK && obj != NULL, "client mf retry hr=0x%08lx", (unsigned long)hr);
        if (obj) IUnknown_Release(obj);
        CoRegisterMessageFilter(NULL, NULL);

        /* Server STA shutdown drops locks & calls ReleaseConnection(..., FALSE) BEFORE proxy release */
        SetEvent(ha.stop);
        WaitForSingleObject(th, 5000);
        CHECK(g_locks == 0 && g_extconns == 0 && g_last_rel_closes == FALSE,
              "server shutdown locks=%ld ec=%lu lrc=%d", (long)g_locks, (unsigned long)g_extconns, g_last_rel_closes);
        IClassFactory_Release(proxy);
        CHECK(g_locks == 0, "after proxy release locks=%ld", (long)g_locks);
    } else {
        SetEvent(ha.stop);
        WaitForSingleObject(th, 5000);
    }
    CloseHandle(th);
    CloseHandle(ha.ready);
    CloseHandle(ha.stop);
    IStream_Release(ha.stm);

    /* 3d. FTM NORMAL post-release UnmarshalInterface & MSHCTX_LOCAL MEOW header */
    IUnknown *ftm_unk = NULL;
    IMarshal *ftm = NULL;
    hr = CoCreateFreeThreadedMarshaler(NULL, &ftm_unk);
    CHECK(hr == S_OK && ftm_unk, "CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
    if (ftm_unk) {
        IUnknown_QueryInterface(ftm_unk, &IID_IMarshal, (void **)&ftm);
        IUnknown_Release(ftm_unk);
    }
    if (ftm) {
        g_locks = 0;
        IStream *st = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &st);
        IMarshal_MarshalInterface(ftm, st, &IID_IClassFactory, &g_cf, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        IMarshal_ReleaseMarshalData(ftm, st);
        CHECK(g_locks == 0, "FTM ReleaseMarshalData locks=%ld", (long)g_locks);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        IUnknown *p2 = NULL;
        hr = IMarshal_UnmarshalInterface(ftm, st, &IID_IUnknown, (void **)&p2);
        CHECK(hr == S_OK && p2 && g_locks == 0, "FTM post-release unmarshal hr=0x%08lx locks=%ld", (unsigned long)hr, (long)g_locks);

        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        hr = IMarshal_MarshalInterface(ftm, st, &IID_IClassFactory, &g_cf, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        CHECK(hr == S_OK, "FTM MSHCTX_LOCAL marshal hr=0x%08lx", (unsigned long)hr);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        DWORD sig = 0; ULONG got = 0;
        IStream_Read(st, &sig, 4, &got);
        CHECK(got == 4 && sig == 0x574F454Du, "FTM MSHCTX_LOCAL MEOW sig=0x%08lx", (unsigned long)sig);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        hr = CoReleaseMarshalData(st);
        CHECK(hr == S_OK, "FTM MSHCTX_LOCAL CoReleaseMarshalData hr=0x%08lx", (unsigned long)hr);
        IStream_Release(st);
        IMarshal_Release(ftm);
    }

    CoUninitialize();
}

/* ---- 4. dplayx tests ---- */
typedef struct {
    DWORD dwSize, dwFlags, dwMaxBufferSize, dwMaxQueueSize, dwMaxPlayers;
    DWORD dwHundredBaud, dwLatency, dwMaxLocalPlayers, dwHeaderLength, dwTimeout;
} MY_DPCAPS;

static DWORD g_enum_conn_seen_flags = 0;
static int g_enum_conn_cnt = 0;
static BOOL WINAPI my_enum_conn_cb(const GUID *sp, void *conn, DWORD sz, const void *nm, DWORD flags, void *ctx)
{
    (void)sp; (void)conn; (void)sz; (void)nm; (void)ctx;
    g_enum_conn_seen_flags = flags;
    g_enum_conn_cnt++;
    return TRUE;
}

static int g_enum_addr_types_cnt = 0;
static BOOL WINAPI my_enum_addr_type_cb(const GUID *dt, void *ctx, DWORD flags)
{
    (void)ctx; (void)flags;
    if (dt && IsEqualGUID(dt, &kDpaidInet)) g_enum_addr_types_cnt++;
    return TRUE;
}

static void test_dplayx(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE hdp = LoadLibraryA("dplayx.dll");
    CHECK(hdp != NULL, "LoadLibrary dplayx.dll");
    if (hdp) {
        typedef HRESULT (WINAPI *dpc_t)(const GUID *, void **, void *);
        dpc_t pDirectPlayCreate = (dpc_t)(void *)GetProcAddress(hdp, "DirectPlayCreate");
        CHECK(pDirectPlayCreate != NULL, "GetProcAddress DirectPlayCreate");
        if (pDirectPlayCreate) {
            void *dp = NULL;
            CHECK(pDirectPlayCreate(NULL, NULL, NULL) == E_INVALIDARG, "DirectPlayCreate(NULL,NULL)");
            CHECK(pDirectPlayCreate(&GUID_NULL, NULL, NULL) == E_INVALIDARG, "DirectPlayCreate(GUID_NULL,NULL)");
            CHECK(pDirectPlayCreate(NULL, &dp, NULL) == E_INVALIDARG, "DirectPlayCreate(NULL,&dp)");
            HRESULT hr = pDirectPlayCreate(&GUID_NULL, &dp, NULL);
            CHECK(hr == S_OK && dp != NULL, "DirectPlayCreate(GUID_NULL,&dp) hr=0x%08lx", (unsigned long)hr);
            if (dp) IUnknown_Release((IUnknown *)dp);
        }
    }

    /* IDirectPlay4A vtable slots:
     * 14=GetCaps, 23=Initialize, 35=EnumConnections, 50=GetMessageQueue */
    void **dp4 = NULL;
    HRESULT hr = CoCreateInstance(&kClsidDirectPlay, NULL, CLSCTX_INPROC_SERVER, &kIidDirectPlay4A, (void **)&dp4);
    CHECK(hr == S_OK && dp4 != NULL, "CoCreateInstance IDirectPlay4A hr=0x%08lx", (unsigned long)hr);
    if (dp4) {
        void **vt = (void **)*dp4;
        typedef HRESULT (WINAPI *init_t)(void *, const GUID *);
        typedef HRESULT (WINAPI *caps_t)(void *, MY_DPCAPS *, DWORD);
        typedef HRESULT (WINAPI *enumc_t)(void *, const GUID *, void *, void *, DWORD);
        typedef HRESULT (WINAPI *gmq_t)(void *, DWORD, DWORD, DWORD, DWORD *, DWORD *);

        /* GetMessageQueue before Initialize -> DPERR_UNINITIALIZED (0x88770140), out-params untouched */
        DWORD mc = 0xdeadbeef, bc = 0xdeadbeef;
        hr = ((gmq_t)vt[50])(dp4, 0, 0, 0, &mc, &bc);
        CHECK(hr == (HRESULT)0x88770140 && mc == 0xdeadbeef && bc == 0xdeadbeef,
              "GetMessageQueue uninit hr=0x%08lx mc=0x%lx", (unsigned long)hr, (unsigned long)mc);

        /* EnumConnections with DPCONNECTION_DIRECTPLAY | DPCONNECTION_DIRECTPLAYLOBBY (3) */
        g_enum_conn_cnt = 0; g_enum_conn_seen_flags = 0;
        hr = ((enumc_t)vt[35])(dp4, NULL, (void *)my_enum_conn_cb, NULL, 3);
        CHECK(hr == S_OK && g_enum_conn_cnt >= 3 && g_enum_conn_seen_flags == 3,
              "EnumConnections(3) hr=0x%08lx cnt=%d flags=%lu", (unsigned long)hr, g_enum_conn_cnt, (unsigned long)g_enum_conn_seen_flags);

        /* Initialize TCP/IP + GetCaps(0) & GetCaps(DPGETCAPS_GUARANTEED=1) */
        hr = ((init_t)vt[23])(dp4, &kDpspTcpIp);
        CHECK(hr == S_OK, "IDirectPlay4A::Initialize hr=0x%08lx", (unsigned long)hr);

        MY_DPCAPS c0 = { sizeof(c0) };
        hr = ((caps_t)vt[14])(dp4, &c0, 0);
        CHECK(hr == S_OK && c0.dwFlags == 0x10060u && c0.dwMaxBufferSize == 65479u &&
              c0.dwMaxQueueSize == 0u && c0.dwMaxPlayers == 65536u && c0.dwHundredBaud == 0u && c0.dwLatency == 500u,
              "GetCaps(0) flags=0x%lx maxbuf=%lu maxpl=%lu lat=%lu",
              (unsigned long)c0.dwFlags, (unsigned long)c0.dwMaxBufferSize, (unsigned long)c0.dwMaxPlayers, (unsigned long)c0.dwLatency);

        MY_DPCAPS c1 = { sizeof(c1) };
        hr = ((caps_t)vt[14])(dp4, &c1, 1);
        CHECK(hr == S_OK && c1.dwMaxBufferSize == 1048547u && c1.dwMaxPlayers == 64u,
              "GetCaps(GUARANTEED) maxbuf=%lu maxpl=%lu", (unsigned long)c1.dwMaxBufferSize, (unsigned long)c1.dwMaxPlayers);

        /* GetMessageQueue flag & player validation */
        mc = 0xdeadbeef; bc = 0xdeadbeef;
        hr = ((gmq_t)vt[50])(dp4, 0, 0, 3, &mc, &bc);
        CHECK(hr == (HRESULT)0x88770078 /* DPERR_INVALIDFLAGS */ && mc == 0xdeadbeef,
              "GetMessageQueue(3) hr=0x%08lx", (unsigned long)hr);
        hr = ((gmq_t)vt[50])(dp4, 0x7734, 0, 2, &mc, &bc);
        CHECK(hr == (HRESULT)0x88770096 /* DPERR_INVALIDPLAYER */ && mc == 0xdeadbeef,
              "GetMessageQueue(bad from) hr=0x%08lx", (unsigned long)hr);
        hr = ((gmq_t)vt[50])(dp4, 0, 0, 2, &mc, &bc);
        CHECK(hr == S_OK && mc == 0 && bc == 0, "GetMessageQueue(0,0,2) hr=0x%08lx", (unsigned long)hr);

        /* Review #4: Send payload exceeding 20-bit DP4 wire frame length must return E_INVALIDARG */
        typedef HRESULT (WINAPI *send_t)(void *, DWORD, DWORD, DWORD, void *, DWORD);
        BYTE tiny = 0;
        hr = ((send_t)vt[26])(dp4, 1, 0, 1, &tiny, 0xFFFFFu - 20u);
        CHECK(hr == E_INVALIDARG, "Send(oversized 20-bit) hr=0x%08lx", (unsigned long)hr);

        IUnknown_Release((IUnknown *)dp4);
    }

    /* IDirectPlayLobby3A::EnumAddressTypes (slot 6) */
    void **dpl = NULL;
    hr = CoCreateInstance(&kClsidDirectPlayLobby, NULL, CLSCTX_INPROC_SERVER, &kIidDirectPlayLobby3A, (void **)&dpl);
    CHECK(hr == S_OK && dpl != NULL, "CoCreateInstance IDirectPlayLobby3A hr=0x%08lx", (unsigned long)hr);
    if (dpl) {
        void **vt = (void **)*dpl;
        typedef HRESULT (WINAPI *eat_t)(void *, void *, const GUID *, void *, DWORD);
        g_enum_addr_types_cnt = 0;
        hr = ((eat_t)vt[6])(dpl, (void *)my_enum_addr_type_cb, &kDpspTcpIp, NULL, 0);
        CHECK(hr == S_OK && g_enum_addr_types_cnt == 1, "EnumAddressTypes(TCPIP) hr=0x%08lx cnt=%d",
              (unsigned long)hr, g_enum_addr_types_cnt);
        IUnknown_Release((IUnknown *)dpl);
    }

    if (hdp) FreeLibrary(hdp);
    CoUninitialize();
}

int main(void)
{
    test_compobj();
    test_ole2();
    test_marshal();
    test_dplayx();
    if (g_fail) {
        fprintf(stderr, "WAVE_1333_OLE32_DPLAYX_CLOSURE FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1333_OLE32_DPLAYX_CLOSURE OK\n");
    return 0;
}
