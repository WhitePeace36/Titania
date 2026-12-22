/*
 * Regression tests for Wave CB (Phase 1 tail 20-DLL burn-down):
 *   1. qmgr: CLSID_BackgroundCopyManager2_5 / 3_0, IBackgroundCopyJob4 & IBackgroundCopyJob5
 *      (SetProperty/GetProperty all property IDs, peer caching, max download time, terminal state,
 *      bad pointer probing, and GetTimes CreationTime/ModificationTime/TransferCompletionTime).
 *   2. msxml3/msxml6 XMLHTTP & ServerXMLHTTP: QueryInterface/GetSite bad REFIID & ppv probing,
 *      GetTypeInfoCount/GetTypeInfo/open/setRequestHeader/getResponseHeader/get_response* probing,
 *      put_onreadystatechange invalid vtable rejection & live guest IDispatch callback under AppCall,
 *      and send() bad VT_VARIANT|VT_BYREF / VT_ARRAY|VT_UI1 probing.
 *   3. msxml3/msxml6 DOM StaticNamedNodeMap, EntityNode, NotationNode, XtlRuntimeTearOff QI(NULL).
 *   4. activeds ADsSecurityDescriptor QI(NULL).
 *   5. windows.storage CompletedOpenReadOp put_Completed bad vtable rejection & live guest handler.
 *   6. windows.networking.connectivity NetworkInformation statics bad out-pointer probing.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. BITS / qmgr definitions ---- */
static const GUID CLSID_BCM     = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID CLSID_BCM2_5  = { 0x03CA98D6, 0xFF5D, 0x49B8, { 0xAB, 0xC6, 0x03, 0xDD, 0x84, 0x12, 0x70, 0x20 } };
static const GUID CLSID_BCM3_0  = { 0x659CDEA7, 0x489E, 0x11D9, { 0xA9, 0xCD, 0x00, 0x0D, 0x56, 0x96, 0x52, 0x51 } };
static const GUID IID_IBCM      = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };
static const GUID IID_IBCJ4     = { 0x659CDEAE, 0x489E, 0x11D9, { 0xA9, 0xCD, 0x00, 0x0D, 0x56, 0x96, 0x52, 0x51 } };
static const GUID IID_IBCJ5     = { 0xE847030C, 0xBBBA, 0x4657, { 0xAF, 0x6D, 0x48, 0x4A, 0xA4, 0x2B, 0xF1, 0xFE } };

typedef struct {
    FILETIME CreationTime;
    FILETIME ModificationTime;
    FILETIME TransferCompletionTime;
} MY_BG_JOB_TIMES;

typedef union {
    DWORD Dword;
    GUID ClsID;
    BOOL Enable;
    UINT64 Uint64;
    DWORD Target;
} MY_BITS_PROP_VAL;

typedef struct IMyBCM IMyBCM;
typedef struct IMyBCJ5 IMyBCJ5;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyBCM *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyBCM *);
    ULONG   (WINAPI *Release)(IMyBCM *);
    HRESULT (WINAPI *CreateJob)(IMyBCM *, LPCWSTR, DWORD, GUID *, IMyBCJ5 **);
    HRESULT (WINAPI *GetJob)(IMyBCM *, REFGUID, IMyBCJ5 **);
    HRESULT (WINAPI *EnumJobs)(IMyBCM *, DWORD, void **);
    HRESULT (WINAPI *GetErrorDescription)(IMyBCM *, HRESULT, DWORD, LPWSTR *);
} IMyBCMVtbl;
struct IMyBCM { const IMyBCMVtbl *lpVtbl; };

typedef struct {
    /* IUnknown (0..2) */
    HRESULT (WINAPI *QueryInterface)(IMyBCJ5 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyBCJ5 *);
    ULONG   (WINAPI *Release)(IMyBCJ5 *);
    /* IBackgroundCopyJob (3..34) */
    HRESULT (WINAPI *AddFileSet)(IMyBCJ5 *, ULONG, void *);
    HRESULT (WINAPI *AddFile)(IMyBCJ5 *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *EnumFiles)(IMyBCJ5 *, void **);
    HRESULT (WINAPI *Suspend)(IMyBCJ5 *);
    HRESULT (WINAPI *Resume)(IMyBCJ5 *);
    HRESULT (WINAPI *Cancel)(IMyBCJ5 *);
    HRESULT (WINAPI *Complete)(IMyBCJ5 *);
    HRESULT (WINAPI *GetId)(IMyBCJ5 *, GUID *);
    HRESULT (WINAPI *GetType)(IMyBCJ5 *, DWORD *);
    HRESULT (WINAPI *GetProgress)(IMyBCJ5 *, void *);
    HRESULT (WINAPI *GetTimes)(IMyBCJ5 *, MY_BG_JOB_TIMES *);
    HRESULT (WINAPI *GetState)(IMyBCJ5 *, DWORD *);
    void *pad_job1[20];
    /* IBackgroundCopyJob2 (35..42) */
    void *pad_job2[8];
    /* IBackgroundCopyJob3 (43..46) */
    void *pad_job3[4];
    /* IBackgroundCopyJob4 (47..52) */
    HRESULT (WINAPI *SetPeerCachingFlags)(IMyBCJ5 *, DWORD);
    HRESULT (WINAPI *GetPeerCachingFlags)(IMyBCJ5 *, DWORD *);
    HRESULT (WINAPI *GetOwnerIntegrityLevel)(IMyBCJ5 *, ULONG *);
    HRESULT (WINAPI *GetOwnerElevationState)(IMyBCJ5 *, BOOL *);
    HRESULT (WINAPI *SetMaximumDownloadTime)(IMyBCJ5 *, ULONG);
    HRESULT (WINAPI *GetMaximumDownloadTime)(IMyBCJ5 *, ULONG *);
    /* IBackgroundCopyJob5 (53..54) */
    HRESULT (WINAPI *SetProperty)(IMyBCJ5 *, DWORD, MY_BITS_PROP_VAL);
    HRESULT (WINAPI *GetProperty)(IMyBCJ5 *, DWORD, MY_BITS_PROP_VAL *);
} IMyBCJ5Vtbl;
struct IMyBCJ5 { const IMyBCJ5Vtbl *lpVtbl; };

static void test_qmgr_bits45(void)
{
    IMyBCM *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BCM2_5, NULL, CLSCTX_LOCAL_SERVER, &IID_IBCM, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CLSID_BackgroundCopyManager2_5 LOCAL_SERVER hr=0x%08lx", (unsigned long)hr);
    if (mgr) { mgr->lpVtbl->Release(mgr); mgr = NULL; }

    hr = CoCreateInstance(&CLSID_BCM3_0, NULL, CLSCTX_LOCAL_SERVER, &IID_IBCM, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CLSID_BackgroundCopyManager3_0 LOCAL_SERVER hr=0x%08lx", (unsigned long)hr);
    if (mgr) { mgr->lpVtbl->Release(mgr); mgr = NULL; }

    hr = CoCreateInstance(&CLSID_BCM, NULL, CLSCTX_LOCAL_SERVER, &IID_IBCM, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CLSID_BackgroundCopyManager LOCAL_SERVER hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    GUID jid = {0};
    IMyBCJ5 *job = NULL;
    hr = mgr->lpVtbl->CreateJob(mgr, L"WaveCBJob", 0, &jid, &job);
    CHECK(hr == S_OK && job != NULL, "CreateJob hr=0x%08lx", (unsigned long)hr);
    if (!job) { mgr->lpVtbl->Release(mgr); return; }

    MY_BG_JOB_TIMES times = {0};
    hr = job->lpVtbl->GetTimes(job, &times);
    CHECK(hr == S_OK, "GetTimes hr=0x%08lx", (unsigned long)hr);
    CHECK(times.CreationTime.dwHighDateTime != 0, "CreationTime should be non-zero");
    CHECK(times.ModificationTime.dwHighDateTime != 0, "ModificationTime should be non-zero");
    CHECK(times.TransferCompletionTime.dwHighDateTime == 0 && times.TransferCompletionTime.dwLowDateTime == 0,
          "TransferCompletionTime should be 0 before transfer");

    IMyBCJ5 *job4 = NULL, *job5 = NULL;
    hr = job->lpVtbl->QueryInterface(job, &IID_IBCJ4, (void **)&job4);
    CHECK(hr == S_OK && job4 != NULL, "QI IBackgroundCopyJob4 hr=0x%08lx", (unsigned long)hr);
    hr = job->lpVtbl->QueryInterface(job, &IID_IBCJ5, (void **)&job5);
    CHECK(hr == S_OK && job5 != NULL, "QI IBackgroundCopyJob5 hr=0x%08lx", (unsigned long)hr);

    if (job4) {
        DWORD pf = 0xdeadbeef;
        hr = job4->lpVtbl->GetPeerCachingFlags(job4, &pf);
        CHECK(hr == S_OK && pf == 0, "default PeerCachingFlags hr=0x%08lx val=%lu", (unsigned long)hr, (unsigned long)pf);
        hr = job4->lpVtbl->SetPeerCachingFlags(job4, 0x8);
        CHECK(hr == E_INVALIDARG, "invalid PeerCachingFlags hr=0x%08lx", (unsigned long)hr);
        hr = job4->lpVtbl->SetPeerCachingFlags(job4, 0x5);
        CHECK(hr == S_OK, "SetPeerCachingFlags(5) hr=0x%08lx", (unsigned long)hr);
        hr = job4->lpVtbl->GetPeerCachingFlags(job4, &pf);
        CHECK(hr == S_OK && pf == 5, "GetPeerCachingFlags hr=0x%08lx val=%lu", (unsigned long)hr, (unsigned long)pf);
        hr = job4->lpVtbl->GetPeerCachingFlags(job4, (DWORD *)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetPeerCachingFlags bad ptr hr=0x%08lx", (unsigned long)hr);

        ULONG lvl = 0;
        BOOL elev = TRUE;
        hr = job4->lpVtbl->GetOwnerIntegrityLevel(job4, &lvl);
        CHECK(hr == S_OK && lvl == 0x2000, "GetOwnerIntegrityLevel hr=0x%08lx lvl=0x%lx", (unsigned long)hr, (unsigned long)lvl);
        hr = job4->lpVtbl->GetOwnerElevationState(job4, &elev);
        CHECK(hr == S_OK && elev == FALSE, "GetOwnerElevationState hr=0x%08lx elev=%d", (unsigned long)hr, elev);

        ULONG mt = 0;
        hr = job4->lpVtbl->GetMaximumDownloadTime(job4, &mt);
        CHECK(hr == S_OK && mt == 7776000, "default MaxDownloadTime hr=0x%08lx mt=%lu", (unsigned long)hr, (unsigned long)mt);
        hr = job4->lpVtbl->SetMaximumDownloadTime(job4, 12345);
        CHECK(hr == S_OK, "SetMaximumDownloadTime hr=0x%08lx", (unsigned long)hr);
        hr = job4->lpVtbl->GetMaximumDownloadTime(job4, &mt);
        CHECK(hr == S_OK && mt == 12345, "GetMaximumDownloadTime hr=0x%08lx mt=%lu", (unsigned long)hr, (unsigned long)mt);
        job4->lpVtbl->Release(job4);
    }

    if (job5) {
        MY_BITS_PROP_VAL v, out;
        memset(&v, 0, sizeof(v));
        v.Dword = 0x800000ffu;
        hr = job5->lpVtbl->SetProperty(job5, 1 /* COST_FLAGS */, v);
        CHECK(hr == S_OK, "SetProperty COST_FLAGS hr=0x%08lx", (unsigned long)hr);
        memset(&out, 0, sizeof(out));
        hr = job5->lpVtbl->GetProperty(job5, 1, &out);
        CHECK(hr == S_OK && out.Dword == 0x800000ffu, "GetProperty COST_FLAGS hr=0x%08lx val=0x%08lx", (unsigned long)hr, (unsigned long)out.Dword);

        memset(&v, 0, sizeof(v));
        v.ClsID = CLSID_BCM3_0;
        hr = job5->lpVtbl->SetProperty(job5, 2 /* NOTIFICATION_CLSID */, v);
        CHECK(hr == S_OK, "SetProperty NOTIFICATION_CLSID hr=0x%08lx", (unsigned long)hr);
        memset(&out, 0, sizeof(out));
        hr = job5->lpVtbl->GetProperty(job5, 2, &out);
        CHECK(hr == S_OK && memcmp(&out.ClsID, &CLSID_BCM3_0, sizeof(GUID)) == 0, "GetProperty NOTIFICATION_CLSID mismatch");

        memset(&v, 0, sizeof(v));
        v.Uint64 = 0x123456789ABCDEF0ULL;
        hr = job5->lpVtbl->SetProperty(job5, 5 /* MAX_DOWNLOAD_SIZE */, v);
        CHECK(hr == S_OK, "SetProperty MAX_DOWNLOAD_SIZE hr=0x%08lx", (unsigned long)hr);
        memset(&out, 0, sizeof(out));
        hr = job5->lpVtbl->GetProperty(job5, 5, &out);
        CHECK(hr == S_OK && out.Uint64 == 0x123456789ABCDEF0ULL, "GetProperty MAX_DOWNLOAD_SIZE mismatch");

        memset(&v, 0, sizeof(v));
        v.Enable = TRUE;
        hr = job5->lpVtbl->SetProperty(job5, 3 /* DYNAMIC_CONTENT */, v);
        CHECK(hr == S_OK, "SetProperty DYNAMIC_CONTENT hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->SetProperty(job5, 4 /* HIGH_PERFORMANCE */, v);
        CHECK(hr == S_OK, "SetProperty HIGH_PERFORMANCE hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->SetProperty(job5, 10 /* ON_DEMAND_MODE */, v);
        CHECK(hr == S_OK, "SetProperty ON_DEMAND_MODE hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->SetProperty(job5, 99 /* invalid */, v);
        CHECK(hr == E_INVALIDARG, "SetProperty invalid id hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->GetProperty(job5, 99, &out);
        CHECK(hr == E_INVALIDARG, "GetProperty invalid id hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->GetProperty(job5, 1, (MY_BITS_PROP_VAL *)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetProperty bad ptr hr=0x%08lx", (unsigned long)hr);

        /* Transfer a local file and confirm TransferCompletionTime is populated. */
        WCHAR tmp_dir[MAX_PATH], src_path[MAX_PATH], dst_path[MAX_PATH], url[MAX_PATH + 16];
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"qcb", 0, src_path);
        GetTempFileNameW(tmp_dir, L"qcd", 0, dst_path);
        HANDLE hf = CreateFileW(src_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "bits", 4, &wr, NULL);
            CloseHandle(hf);
        }
        swprintf(url, MAX_PATH + 16, L"file://%ls", src_path);
        hr = job->lpVtbl->AddFile(job, url, dst_path);
        CHECK(hr == S_OK, "AddFile hr=0x%08lx", (unsigned long)hr);
        hr = job->lpVtbl->Resume(job);
        CHECK(hr == S_OK, "Resume hr=0x%08lx", (unsigned long)hr);
        memset(&times, 0, sizeof(times));
        hr = job->lpVtbl->GetTimes(job, &times);
        CHECK(hr == S_OK && times.TransferCompletionTime.dwHighDateTime != 0,
              "TransferCompletionTime should be non-zero after transfer");

        hr = job->lpVtbl->Cancel(job);
        CHECK(hr == S_OK, "Cancel hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->SetProperty(job5, 1, v);
        CHECK(hr == (HRESULT)0x80200002u, "SetProperty on cancelled job hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->SetPeerCachingFlags(job5, 1);
        CHECK(hr == (HRESULT)0x80200002u, "SetPeerCachingFlags on cancelled job hr=0x%08lx", (unsigned long)hr);
        hr = job5->lpVtbl->SetMaximumDownloadTime(job5, 60);
        CHECK(hr == (HRESULT)0x80200002u, "SetMaximumDownloadTime on cancelled job hr=0x%08lx", (unsigned long)hr);

        DeleteFileW(src_path);
        DeleteFileW(dst_path);
        job5->lpVtbl->Release(job5);
    }

    job->lpVtbl->Release(job);
    mgr->lpVtbl->Release(mgr);
}

/* ---- 2. msxml_http probing + AppCall callback ---- */
static const GUID CLSID_ServerXMLHTTP60_ = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID IID_IServerXMLHTTP2_   = { 0x2e01311b, 0xc322, 0x4b0a, { 0xbd, 0x77, 0xb9, 0x0c, 0xfd, 0xc8, 0xdc, 0xe7 } };
static const GUID IID_IObjWithSite_      = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };

typedef struct IMySXHR IMySXHR;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMySXHR *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMySXHR *);
    ULONG   (WINAPI *Release)(IMySXHR *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMySXHR *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMySXHR *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IMySXHR *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMySXHR *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *open)(IMySXHR *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    HRESULT (WINAPI *setRequestHeader)(IMySXHR *, BSTR, BSTR);
    HRESULT (WINAPI *getResponseHeader)(IMySXHR *, BSTR, BSTR *);
    HRESULT (WINAPI *getAllResponseHeaders)(IMySXHR *, BSTR *);
    HRESULT (WINAPI *send)(IMySXHR *, VARIANT);
    HRESULT (WINAPI *abort)(IMySXHR *);
    HRESULT (WINAPI *get_status)(IMySXHR *, LONG *);
    HRESULT (WINAPI *get_statusText)(IMySXHR *, BSTR *);
    HRESULT (WINAPI *get_responseXML)(IMySXHR *, IDispatch **);
    HRESULT (WINAPI *get_responseText)(IMySXHR *, BSTR *);
    HRESULT (WINAPI *get_responseBody)(IMySXHR *, VARIANT *);
    HRESULT (WINAPI *get_responseStream)(IMySXHR *, VARIANT *);
    HRESULT (WINAPI *get_readyState)(IMySXHR *, LONG *);
    HRESULT (WINAPI *put_onreadystatechange)(IMySXHR *, IDispatch *);
    HRESULT (WINAPI *setTimeouts)(IMySXHR *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *waitForResponse)(IMySXHR *, VARIANT, VARIANT_BOOL *);
} IMySXHRVtbl;
struct IMySXHR { const IMySXHRVtbl *lpVtbl; };

typedef struct {
    IDispatch iface;
    LONG ref;
    LONG invoked;
} GuestSink;

static HRESULT WINAPI sink_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = iface;
        IDispatch_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(IDispatch *iface)
{
    return (ULONG)InterlockedIncrement(&((GuestSink *)iface)->ref);
}
static ULONG WINAPI sink_release(IDispatch *iface)
{
    return (ULONG)InterlockedDecrement(&((GuestSink *)iface)->ref);
}
static HRESULT WINAPI sink_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI sink_gti(IDispatch *i, UINT a, LCID b, ITypeInfo **c) { (void)i;(void)a;(void)b;*c=NULL; return E_NOTIMPL; }
static HRESULT WINAPI sink_gid(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI sink_invoke(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)ae;
    InterlockedIncrement(&((GuestSink *)iface)->invoked);
    return S_OK;
}
static IDispatchVtbl g_sink_vtbl = {
    sink_qi, sink_addref, sink_release, sink_gtic, sink_gti, sink_gid, sink_invoke
};

static void test_msxml_http_safety(void)
{
    IMySXHR *xhr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ServerXMLHTTP60_, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTP2_, (void **)&xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance ServerXMLHTTP60 hr=0x%08lx", (unsigned long)hr);
    if (!xhr) return;

    void *out = (void *)0xdeadbeef;
    hr = xhr->lpVtbl->QueryInterface(xhr, NULL, &out);
    CHECK(hr == E_INVALIDARG && out == NULL, "XHR QI(NULL) hr=0x%08lx out=%p", (unsigned long)hr, out);
    hr = xhr->lpVtbl->QueryInterface(xhr, &IID_IUnknown, (void **)(uintptr_t)0x1);
    CHECK(hr == E_POINTER, "XHR QI(bad ppv) hr=0x%08lx", (unsigned long)hr);

    hr = xhr->lpVtbl->GetTypeInfoCount(xhr, (UINT *)(uintptr_t)0x1);
    CHECK(hr == E_POINTER, "XHR GetTypeInfoCount(bad) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->GetTypeInfo(xhr, 0, 0, (ITypeInfo **)(uintptr_t)0x1);
    CHECK(hr == E_POINTER, "XHR GetTypeInfo(bad) hr=0x%08lx", (unsigned long)hr);

    /* IObjectWithSite::GetSite probing */
    typedef struct IMySite IMySite;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(IMySite *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(IMySite *);
        ULONG   (WINAPI *Release)(IMySite *);
        HRESULT (WINAPI *SetSite)(IMySite *, IUnknown *);
        HRESULT (WINAPI *GetSite)(IMySite *, REFIID, void **);
    } IMySiteVtbl;
    struct IMySite { const IMySiteVtbl *lpVtbl; };
    IMySite *site = NULL;
    hr = xhr->lpVtbl->QueryInterface(xhr, &IID_IObjWithSite_, (void **)&site);
    CHECK(hr == S_OK && site != NULL, "QI IObjectWithSite hr=0x%08lx", (unsigned long)hr);
    if (site) {
        out = (void *)0xdeadbeef;
        hr = site->lpVtbl->GetSite(site, NULL, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "GetSite(NULL) hr=0x%08lx", (unsigned long)hr);
        hr = site->lpVtbl->GetSite(site, &IID_IUnknown, (void **)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetSite(bad ppv) hr=0x%08lx", (unsigned long)hr);
        static void *zero_vtbl_site[8] = {0};
        struct { void **vt; } zero_site_obj = { zero_vtbl_site };
        hr = site->lpVtbl->SetSite(site, (IUnknown *)&zero_site_obj);
        CHECK(hr == E_INVALIDARG, "SetSite(zeroed vtable) hr=0x%08lx", (unsigned long)hr);
        site->lpVtbl->Release(site);
    }

    /* Bad BSTR & out-param probes */
    VARIANT vempty; VariantInit(&vempty);
    BSTR b_url = SysAllocString(L"http://127.0.0.1:1/");
    BSTR b_get = SysAllocString(L"GET");
    BSTR b_hdr = SysAllocString(L"X-Test");
    hr = xhr->lpVtbl->open(xhr, (BSTR)(uintptr_t)0x1, b_url, vempty, vempty, vempty);
    CHECK(hr == E_INVALIDARG, "open(bad method) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->setRequestHeader(xhr, (BSTR)(uintptr_t)0x1, b_hdr);
    CHECK(hr == E_INVALIDARG, "setRequestHeader(bad name) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->setRequestHeader(xhr, b_hdr, (BSTR)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "setRequestHeader(bad val) hr=0x%08lx", (unsigned long)hr);
    BSTR b_out = NULL;
    hr = xhr->lpVtbl->getResponseHeader(xhr, (BSTR)(uintptr_t)0x1, &b_out);
    CHECK(hr == E_INVALIDARG, "getResponseHeader(bad name) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->get_responseText(xhr, (BSTR *)(uintptr_t)0x1);
    CHECK(hr == E_POINTER, "get_responseText(bad) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->get_responseXML(xhr, (IDispatch **)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "get_responseXML(bad) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->get_responseBody(xhr, (VARIANT *)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "get_responseBody(bad) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->get_responseStream(xhr, (VARIANT *)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "get_responseStream(bad) hr=0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->waitForResponse(xhr, vempty, (VARIANT_BOOL *)(uintptr_t)0x1);
    CHECK(hr == E_POINTER, "waitForResponse(bad) hr=0x%08lx", (unsigned long)hr);

    /* put_onreadystatechange: reject bad pointer & zeroed vtable, invoke valid guest sink under AppCall */
    hr = xhr->lpVtbl->put_onreadystatechange(xhr, (IDispatch *)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "put_onreadystatechange(bad) hr=0x%08lx", (unsigned long)hr);
    static void *zero_vtbl_disp[8] = {0};
    struct { void **vt; } zero_disp_obj = { zero_vtbl_disp };
    hr = xhr->lpVtbl->put_onreadystatechange(xhr, (IDispatch *)&zero_disp_obj);
    CHECK(hr == E_INVALIDARG, "put_onreadystatechange(zeroed vtable) hr=0x%08lx", (unsigned long)hr);

    GuestSink sink = { { &g_sink_vtbl }, 1, 0 };
    hr = xhr->lpVtbl->put_onreadystatechange(xhr, &sink.iface);
    CHECK(hr == S_OK && sink.ref == 2, "put_onreadystatechange(valid) hr=0x%08lx ref=%ld", (unsigned long)hr, sink.ref);

    VARIANT vfalse; VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    hr = xhr->lpVtbl->open(xhr, b_get, b_url, vfalse, vempty, vempty);
    CHECK(hr == S_OK && sink.invoked == 1, "open fired guest sink hr=0x%08lx invoked=%ld", (unsigned long)hr, sink.invoked);

    /* send() with bad VT_VARIANT|VT_BYREF and bad VT_ARRAY|VT_UI1 */
    VARIANT vbad; VariantInit(&vbad);
    vbad.vt = VT_VARIANT | VT_BYREF;
    vbad.pvarVal = (VARIANT *)(uintptr_t)0x1;
    hr = xhr->lpVtbl->send(xhr, vbad);
    CHECK(hr == E_INVALIDARG, "send(bad BYREF) hr=0x%08lx", (unsigned long)hr);

    vbad.vt = VT_ARRAY | VT_UI1;
    vbad.parray = (SAFEARRAY *)(uintptr_t)0x1;
    hr = xhr->lpVtbl->send(xhr, vbad);
    CHECK(hr == E_INVALIDARG, "send(bad SAFEARRAY) hr=0x%08lx", (unsigned long)hr);

    hr = xhr->lpVtbl->put_onreadystatechange(xhr, NULL);
    CHECK(hr == S_OK && sink.ref == 1, "clear sink hr=0x%08lx ref=%ld", (unsigned long)hr, sink.ref);

    SysFreeString(b_url);
    SysFreeString(b_get);
    SysFreeString(b_hdr);
    xhr->lpVtbl->Release(xhr);
}

/* ---- 3. msxml DOM StaticNamedNodeMap / EntityNode / NotationNode / XtlRuntimeTearOff QI(NULL) ---- */
static const GUID CLSID_DOMDocument30_ = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const GUID IID_IXMLDOMDoc_      = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID IID_IXTLRuntime_     = { 0x3efaa425, 0x272f, 0x11d2, { 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82 } };

typedef struct IMyDoc IMyDoc;
typedef struct IMyDoctype IMyDoctype;
typedef struct IMyNodeMap IMyNodeMap;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyNodeMap *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyNodeMap *);
    ULONG   (WINAPI *Release)(IMyNodeMap *);
    void *pad_disp[4];
    void *pad_map[3];
    HRESULT (WINAPI *get_item)(IMyNodeMap *, LONG, IUnknown **);
} IMyNodeMapVtbl;
struct IMyNodeMap { const IMyNodeMapVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyDoctype *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyDoctype *);
    ULONG   (WINAPI *Release)(IMyDoctype *);
    void *pad_node[40];
    HRESULT (WINAPI *get_name)(IMyDoctype *, BSTR *);
    HRESULT (WINAPI *get_entities)(IMyDoctype *, IMyNodeMap **);
    HRESULT (WINAPI *get_notations)(IMyDoctype *, IMyNodeMap **);
} IMyDoctypeVtbl;
struct IMyDoctype { const IMyDoctypeVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyDoc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyDoc *);
    ULONG   (WINAPI *Release)(IMyDoc *);
    void *pad_node[40];
    HRESULT (WINAPI *get_doctype)(IMyDoc *, IMyDoctype **);
    void *pad_doc[21];
    HRESULT (WINAPI *loadXML)(IMyDoc *, BSTR, VARIANT_BOOL *);
} IMyDocVtbl;
struct IMyDoc { const IMyDocVtbl *lpVtbl; };

static void test_msxml_dom_qi_null(void)
{
    IMyDoc *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument30_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc_, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument30 hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    BSTR xml = SysAllocString(L"<!DOCTYPE r [<!ELEMENT r EMPTY><!ENTITY e \"val\"><!NOTATION n SYSTEM \"sys\">]><r/>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = doc->lpVtbl->loadXML(doc, xml, &ok);
    SysFreeString(xml);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML hr=0x%08lx ok=%d", (unsigned long)hr, ok);

    IMyDoctype *dt = NULL;
    hr = doc->lpVtbl->get_doctype(doc, &dt);
    CHECK(hr == S_OK && dt != NULL, "get_doctype hr=0x%08lx", (unsigned long)hr);
    if (dt) {
        IMyNodeMap *ents = NULL, *nots = NULL;
        hr = dt->lpVtbl->get_entities(dt, &ents);
        CHECK(hr == S_OK && ents != NULL, "get_entities hr=0x%08lx", (unsigned long)hr);
        if (ents) {
            void *p = (void *)0xdeadbeef;
            hr = ents->lpVtbl->QueryInterface(ents, NULL, &p);
            CHECK(hr == E_POINTER && p == NULL, "StaticNamedNodeMap QI(NULL) hr=0x%08lx", (unsigned long)hr);
            IUnknown *ent = NULL;
            hr = ents->lpVtbl->get_item(ents, 0, &ent);
            CHECK(hr == S_OK && ent != NULL, "entities.item(0) hr=0x%08lx", (unsigned long)hr);
            if (ent) {
                p = (void *)0xdeadbeef;
                hr = IUnknown_QueryInterface(ent, NULL, &p);
                CHECK(hr == E_POINTER && p == NULL, "EntityNode QI(NULL) hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release(ent);
            }
            ents->lpVtbl->Release(ents);
        }
        hr = dt->lpVtbl->get_notations(dt, &nots);
        CHECK(hr == S_OK && nots != NULL, "get_notations hr=0x%08lx", (unsigned long)hr);
        if (nots) {
            IUnknown *notn = NULL;
            hr = nots->lpVtbl->get_item(nots, 0, &notn);
            CHECK(hr == S_OK && notn != NULL, "notations.item(0) hr=0x%08lx", (unsigned long)hr);
            if (notn) {
                void *p = (void *)0xdeadbeef;
                hr = IUnknown_QueryInterface(notn, NULL, &p);
                CHECK(hr == E_POINTER && p == NULL, "NotationNode QI(NULL) hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release(notn);
            }
            nots->lpVtbl->Release(nots);
        }
        dt->lpVtbl->Release(dt);
    }

    IUnknown *xtl = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_IXTLRuntime_, (void **)&xtl);
    CHECK(hr == S_OK && xtl != NULL, "QI IXTLRuntime hr=0x%08lx", (unsigned long)hr);
    if (xtl) {
        void *p = (void *)0xdeadbeef;
        hr = IUnknown_QueryInterface(xtl, NULL, &p);
        CHECK(hr == E_POINTER && p == NULL, "XtlRuntimeTearOff QI(NULL) hr=0x%08lx", (unsigned long)hr);
        IUnknown_Release(xtl);
    }

    doc->lpVtbl->Release(doc);
}

/* ---- 4. activeds ADsSecurityDescriptor QI(NULL) ---- */
typedef HRESULT (WINAPI *fn_ConvertSecDescriptorToVariant)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *);

static void test_activeds_qi_null(void)
{
    HMODULE ads = LoadLibraryA("activeds.dll");
    CHECK(ads != NULL, "LoadLibrary activeds.dll");
    if (!ads) return;
    fn_ConvertSecDescriptorToVariant pConv =
        (fn_ConvertSecDescriptorToVariant)(void *)GetProcAddress(ads, "ConvertSecDescriptorToVariant");
    CHECK(pConv != NULL, "GetProcAddress ConvertSecDescriptorToVariant");
    if (!pConv) return;

    /* Minimal valid 20-byte self-relative SECURITY_DESCRIPTOR (Revision=1, Control=SE_SELF_RELATIVE=0x8000) */
    BYTE sd_buf[20];
    memset(sd_buf, 0, sizeof(sd_buf));
    sd_buf[0] = 1;
    sd_buf[2] = 0x00;
    sd_buf[3] = 0x80;
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = pConv(NULL, NULL, 0, sd_buf, sizeof(sd_buf), &v);
    CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL,
          "ConvertSecDescriptorToVariant hr=0x%08lx vt=%u", (unsigned long)hr, v.vt);
    if (v.vt == VT_DISPATCH && v.pdispVal) {
        void *p = (void *)0xdeadbeef;
        hr = IDispatch_QueryInterface(v.pdispVal, NULL, &p);
        CHECK(hr == E_INVALIDARG && p == NULL, "ADsSecurityDescriptor QI(NULL) hr=0x%08lx", (unsigned long)hr);
        VariantClear(&v);
    }
}

/* ---- 5 & 6. WinRT windows.storage & windows.networking.connectivity ---- */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *fn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *fn_RoInitialize)(DWORD);
typedef void    (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *fn_RoActivateInstance)(HSTRING_, IUnknown **);

static const GUID IID_IRasRefStatics_ = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64 } };
static const GUID IID_INetInfoStatics_ = { 0x5074f851, 0x950d, 0x4165, { 0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea } };

typedef struct IMyRasRefStatics IMyRasRefStatics;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyRasRefStatics *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyRasRefStatics *);
    ULONG   (WINAPI *Release)(IMyRasRefStatics *);
    void *pad_insp[3];
    HRESULT (WINAPI *CreateFromFile)(IMyRasRefStatics *, void *, void **);
    HRESULT (WINAPI *CreateFromUri)(IMyRasRefStatics *, void *, void **);
    HRESULT (WINAPI *CreateFromStream)(IMyRasRefStatics *, IUnknown *, void **);
} IMyRasRefStaticsVtbl;
struct IMyRasRefStatics { const IMyRasRefStaticsVtbl *lpVtbl; };

typedef struct IMyRasRef IMyRasRef;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyRasRef *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyRasRef *);
    ULONG   (WINAPI *Release)(IMyRasRef *);
    void *pad_insp[3];
    HRESULT (WINAPI *OpenReadAsync)(IMyRasRef *, void **);
} IMyRasRefVtbl;
struct IMyRasRef { const IMyRasRefVtbl *lpVtbl; };

typedef struct IMyAsyncOp IMyAsyncOp;
typedef struct IMyAsyncHandler IMyAsyncHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyAsyncHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyAsyncHandler *);
    ULONG   (WINAPI *Release)(IMyAsyncHandler *);
    HRESULT (WINAPI *Invoke)(IMyAsyncHandler *, IMyAsyncOp *, DWORD);
} IMyAsyncHandlerVtbl;
struct IMyAsyncHandler { const IMyAsyncHandlerVtbl *lpVtbl; LONG ref; LONG invoked; DWORD status; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyAsyncOp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyAsyncOp *);
    ULONG   (WINAPI *Release)(IMyAsyncOp *);
    void *pad_insp[3];
    HRESULT (WINAPI *put_Completed)(IMyAsyncOp *, IMyAsyncHandler *);
    HRESULT (WINAPI *get_Completed)(IMyAsyncOp *, IMyAsyncHandler **);
    HRESULT (WINAPI *GetResults)(IMyAsyncOp *, IUnknown **);
} IMyAsyncOpVtbl;
struct IMyAsyncOp { const IMyAsyncOpVtbl *lpVtbl; };

static HRESULT WINAPI ah_qi(IMyAsyncHandler *h, REFIID r, void **p) { (void)h;(void)r;*p=NULL; return E_NOINTERFACE; }
static ULONG   WINAPI ah_add(IMyAsyncHandler *h) { return (ULONG)InterlockedIncrement(&h->ref); }
static ULONG   WINAPI ah_rel(IMyAsyncHandler *h) { return (ULONG)InterlockedDecrement(&h->ref); }
static HRESULT WINAPI ah_inv(IMyAsyncHandler *h, IMyAsyncOp *op, DWORD st)
{
    (void)op;
    h->status = st;
    InterlockedIncrement(&h->invoked);
    return S_OK;
}
static const IMyAsyncHandlerVtbl g_ah_vtbl = { ah_qi, ah_add, ah_rel, ah_inv };

typedef struct IMyNetInfo IMyNetInfo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyNetInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyNetInfo *);
    ULONG   (WINAPI *Release)(IMyNetInfo *);
    HRESULT (WINAPI *GetIids)(IMyNetInfo *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IMyNetInfo *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IMyNetInfo *, int *);
    HRESULT (WINAPI *GetConnectionProfiles)(IMyNetInfo *, void **);
    HRESULT (WINAPI *GetInternetConnectionProfile)(IMyNetInfo *, void **);
    HRESULT (WINAPI *GetLanIdentifiers)(IMyNetInfo *, void **);
    HRESULT (WINAPI *GetHostNames)(IMyNetInfo *, void **);
    HRESULT (WINAPI *GetProxyConfigurationAsync)(IMyNetInfo *, IUnknown *, void **);
    HRESULT (WINAPI *GetSortedEndpointPairs)(IMyNetInfo *, IUnknown *, UINT32, void **);
} IMyNetInfoVtbl;
struct IMyNetInfo { const IMyNetInfoVtbl *lpVtbl; };

static void test_winrt_storage_and_net(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary combase.dll");
    if (!combase) return;
    fn_WindowsCreateString pCreateStr = (fn_WindowsCreateString)(void *)GetProcAddress(combase, "WindowsCreateString");
    fn_WindowsDeleteString pDeleteStr = (fn_WindowsDeleteString)(void *)GetProcAddress(combase, "WindowsDeleteString");
    fn_RoInitialize pRoInit = (fn_RoInitialize)(void *)GetProcAddress(combase, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)(void *)GetProcAddress(combase, "RoUninitialize");
    fn_RoGetActivationFactory pRoGetAF = (fn_RoGetActivationFactory)(void *)GetProcAddress(combase, "RoGetActivationFactory");
    fn_RoActivateInstance pRoAct = (fn_RoActivateInstance)(void *)GetProcAddress(combase, "RoActivateInstance");
    CHECK(pCreateStr && pDeleteStr && pRoInit && pRoUninit && pRoGetAF && pRoAct, "combase WinRT exports");
    if (!pCreateStr || !pDeleteStr || !pRoInit || !pRoUninit || !pRoGetAF || !pRoAct) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    /* 5. windows.storage CompletedOpenReadOp put_Completed / get_Completed */
    HSTRING_ hs_mem = NULL, hs_ref = NULL;
    const WCHAR *cls_mem = L"Windows.Storage.Streams.InMemoryRandomAccessStream";
    const WCHAR *cls_ref = L"Windows.Storage.Streams.RandomAccessStreamReference";
    pCreateStr(cls_mem, (UINT32)wcslen(cls_mem), &hs_mem);
    pCreateStr(cls_ref, (UINT32)wcslen(cls_ref), &hs_ref);

    IUnknown *mem_stream = NULL;
    HRESULT hr = pRoAct(hs_mem, &mem_stream);
    CHECK(hr == S_OK && mem_stream != NULL, "RoActivateInstance InMemoryRandomAccessStream hr=0x%08lx", (unsigned long)hr);

    IMyRasRefStatics *ref_stat = NULL;
    hr = pRoGetAF(hs_ref, &IID_IRasRefStatics_, (void **)&ref_stat);
    CHECK(hr == S_OK && ref_stat != NULL, "RoGetActivationFactory RandomAccessStreamReference hr=0x%08lx", (unsigned long)hr);

    if (mem_stream && ref_stat) {
        IMyRasRef *ras_ref = NULL;
        hr = ref_stat->lpVtbl->CreateFromStream(ref_stat, mem_stream, (void **)&ras_ref);
        CHECK(hr == S_OK && ras_ref != NULL, "CreateFromStream hr=0x%08lx", (unsigned long)hr);
        if (ras_ref) {
            IMyAsyncOp *op = NULL;
            hr = ras_ref->lpVtbl->OpenReadAsync(ras_ref, (void **)&op);
            CHECK(hr == S_OK && op != NULL, "OpenReadAsync hr=0x%08lx", (unsigned long)hr);
            if (op) {
                hr = op->lpVtbl->put_Completed(op, (IMyAsyncHandler *)(uintptr_t)0x1);
                CHECK(hr == E_INVALIDARG, "put_Completed(bad ptr) hr=0x%08lx", (unsigned long)hr);

                IMyAsyncHandler ah = { &g_ah_vtbl, 1, 0, 0 };
                hr = op->lpVtbl->put_Completed(op, &ah);
                CHECK(hr == S_OK && ah.invoked == 1 && ah.status == 1 && ah.ref == 2,
                      "put_Completed(valid) hr=0x%08lx invoked=%ld status=%lu ref=%ld",
                      (unsigned long)hr, ah.invoked, (unsigned long)ah.status, ah.ref);

                hr = op->lpVtbl->put_Completed(op, &ah);
                CHECK(hr == (HRESULT)0x80000018u && ah.ref == 2,
                      "put_Completed(dup) hr=0x%08lx ref=%ld", (unsigned long)hr, ah.ref);

                IMyAsyncHandler *got = NULL;
                hr = op->lpVtbl->get_Completed(op, &got);
                CHECK(hr == S_OK && got == &ah && ah.ref == 3,
                      "get_Completed hr=0x%08lx got=%p ref=%ld", (unsigned long)hr, (void *)got, ah.ref);
                if (got) got->lpVtbl->Release(got);

                op->lpVtbl->Release(op);
                CHECK(ah.ref == 1, "handler released on op destruction ref=%ld", ah.ref);
            }
            ras_ref->lpVtbl->Release(ras_ref);
        }
    }
    if (ref_stat) ref_stat->lpVtbl->Release(ref_stat);
    if (mem_stream) IUnknown_Release(mem_stream);
    pDeleteStr(hs_mem);
    pDeleteStr(hs_ref);

    /* 6. windows.networking.connectivity NetworkInformation bad out-pointer probes */
    HSTRING_ hs_net = NULL;
    const WCHAR *cls_net = L"Windows.Networking.Connectivity.NetworkInformation";
    pCreateStr(cls_net, (UINT32)wcslen(cls_net), &hs_net);
    IMyNetInfo *ni = NULL;
    hr = pRoGetAF(hs_net, &IID_INetInfoStatics_, (void **)&ni);
    CHECK(hr == S_OK && ni != NULL, "RoGetActivationFactory NetworkInformation hr=0x%08lx", (unsigned long)hr);
    if (ni) {
        hr = ni->lpVtbl->GetTrustLevel(ni, (int *)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetTrustLevel(bad) hr=0x%08lx", (unsigned long)hr);
        hr = ni->lpVtbl->GetConnectionProfiles(ni, (void **)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetConnectionProfiles(bad) hr=0x%08lx", (unsigned long)hr);
        hr = ni->lpVtbl->GetInternetConnectionProfile(ni, (void **)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetInternetConnectionProfile(bad) hr=0x%08lx", (unsigned long)hr);
        hr = ni->lpVtbl->GetLanIdentifiers(ni, (void **)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetLanIdentifiers(bad) hr=0x%08lx", (unsigned long)hr);
        hr = ni->lpVtbl->GetHostNames(ni, (void **)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetHostNames(bad) hr=0x%08lx", (unsigned long)hr);
        hr = ni->lpVtbl->GetProxyConfigurationAsync(ni, NULL, (void **)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetProxyConfigurationAsync(bad) hr=0x%08lx", (unsigned long)hr);
        hr = ni->lpVtbl->GetSortedEndpointPairs(ni, NULL, 0, (void **)(uintptr_t)0x1);
        CHECK(hr == E_POINTER, "GetSortedEndpointPairs(bad out) hr=0x%08lx", (unsigned long)hr);
        void *sorted_out = (void *)0xdeadbeef;
        static void *zero_vtbl_ep[10] = {0};
        struct { void **vt; } zero_ep = { zero_vtbl_ep };
        hr = ni->lpVtbl->GetSortedEndpointPairs(ni, (IUnknown *)&zero_ep, 0, &sorted_out);
        CHECK(hr == E_INVALIDARG && sorted_out == NULL, "GetSortedEndpointPairs(zeroed vtable) hr=0x%08lx out=%p", (unsigned long)hr, sorted_out);
        ni->lpVtbl->Release(ni);
    }
    pDeleteStr(hs_net);
    pRoUninit();
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_qmgr_bits45();
    test_msxml_http_safety();
    test_msxml_dom_qi_null();
    test_activeds_qi_null();
    test_winrt_storage_and_net();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_CB_P1_TAIL_1439 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_CB_P1_TAIL_1439 OK\n");
    return 0;
}
