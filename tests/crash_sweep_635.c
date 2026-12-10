/* Wave 635: Wine Conformance Crash Sweep — MF, RTWorkQ, Crypt32, WinRT Storage/AppModel */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static const GUID kIID_IMFShutdown = { 0x97ec2ea4, 0x0e42, 0x4937, { 0x97,0xac,0x9d,0x6d,0x32,0x88,0x24,0xe1 } };
static const GUID kIID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const GUID kIID_IMFRateControl = { 0x88ddcd21, 0x03c3, 0x4275, { 0x91,0xed,0x55,0xee,0x39,0x29,0x32,0x8f } };
static const GUID kIID_IMFRateSupport = { 0x0a9ccdbc, 0xd797, 0x4563, { 0x96,0x67,0x94,0xec,0x5d,0x79,0x29,0x2d } };
static const GUID kMF_RATE_CONTROL_SERVICE = { 0x866fa297, 0xb802, 0x4bf8, { 0x9d,0xc9,0x5e,0x3b,0x6a,0x9f,0x53,0xc9 } };
static const GUID kIID_IMFTransform = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const GUID kIID_IMediaObject = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4 } };
static const GUID kCLSID_CWMADecMediaObject = { 0x2eeb4adf, 0x4578, 0x4d10, { 0xbc,0xa7,0xbb,0x95,0x5f,0x56,0x32,0x0a } };
static const GUID kCLSID_CMP3DecMediaObject = { 0xbbeea841, 0x0a63, 0x4f52, { 0xa7,0xab,0xa9,0xb3,0xa8,0x4e,0xd3,0x8a } };
static const GUID kIID_IMFSourceReaderEx = { 0x7b981cf0, 0x560e, 0x4116, { 0x98,0x75,0xb0,0x99,0x89,0x5f,0x23,0xd7 } };
static const GUID kIID_IMFMediaSource = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66 } };

static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IUriRuntimeClassFactory = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };
static const GUID kIID_IPackageManager = { 0x9a7d4b65, 0x5e8f, 0x4fc7, { 0xa2,0xe5,0x7f,0x69,0x25,0xcb,0x8b,0x53 } };
static const GUID kIID_IInputStream = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IOutputStream = { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IBufferFactory = { 0x71af914d, 0xc10f, 0x484b, { 0xbc,0x50,0x14,0xbc,0x62,0x3b,0x3a,0x27 } };
static const GUID kIID_IRasRefStatics = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98,0x6f,0xef,0x3b,0x1a,0x07,0xa9,0x64 } };
static const GUID kIID_IAsyncInfo = { 0x00000036, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* Minimal COM vtables */
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Shutdown)(void *);
    HRESULT (WINAPI *GetShutdownStatus)(void *, DWORD *);
} IMFShutdownVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetService)(void *, const GUID *, const GUID *, void **);
} IMFGetServiceVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetEvent, *BeginGetEvent, *EndGetEvent, *QueueEvent;
    void *SetTopology, *ClearTopologies, *Start, *Pause, *Stop, *Close;
    HRESULT (WINAPI *Shutdown)(void *);
    HRESULT (WINAPI *GetClock)(void *, void **);
} IMFMediaSessionVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *attrs[30];
    void *SetObject, *GetObject;
    HRESULT (WINAPI *GetNodeType)(void *, DWORD *);
    void *GetTopoNodeID, *SetTopoNodeID, *GetInputCount, *GetOutputCount;
    HRESULT (WINAPI *ConnectOutput)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *DisconnectOutput)(void *, DWORD);
} IMFTopologyNodeVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *attrs[30];
    void *GetTopologyID;
    HRESULT (WINAPI *AddNode)(void *, void *);
    void *RemoveNode, *GetNodeCount, *GetNode;
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *CloneFrom)(void *, void *);
} IMFTopologyVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetStreamLimits, *GetStreamCount, *GetStreamIDs, *GetInputStreamInfo, *GetOutputStreamInfo;
    HRESULT (WINAPI *GetAttributes)(void *, void **);
} IMFTransformVtbl_;

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *, DWORD *);
    void *GetInputStreamInfo, *GetOutputStreamInfo, *GetInputType;
    HRESULT (WINAPI *GetOutputType)(void *, DWORD, DWORD, DMO_MT_ *);
    void *SetInputType;
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, const DMO_MT_ *, DWORD);
    void *GetInputCurrentType, *GetOutputCurrentType, *GetInputSizeInfo, *GetOutputSizeInfo;
    void *GetInputMaxLatency, *SetInputMaxLatency, *Flush, *Discontinuity, *AllocateStreamingResources;
    void *FreeStreamingResources, *GetInputStatus, *ProcessInput, *ProcessOutput;
    HRESULT (WINAPI *Lock)(void *, LONG);
} IMediaObjectVtbl_;

static void test_mf_session_and_topology(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfp && mf);
    if (!mfp || !mf) return;

    typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_t)(void);
    typedef HRESULT (WINAPI *cms_t)(void *, void **);
    typedef HRESULT (WINAPI *ctn_t)(DWORD, void **);
    typedef HRESULT (WINAPI *ct_t)(void **);
    startup_t pStartup = (startup_t)(void *)GetProcAddress(mfp, "MFStartup");
    shutdown_t pShutdown = (shutdown_t)(void *)GetProcAddress(mfp, "MFShutdown");
    cms_t pCms = (cms_t)(void *)GetProcAddress(mf, "MFCreateMediaSession");
    ctn_t pCtn = (ctn_t)(void *)GetProcAddress(mf, "MFCreateTopologyNode");
    ct_t pCt = (ct_t)(void *)GetProcAddress(mf, "MFCreateTopology");
    CHECK(pStartup && pShutdown && pCms && pCtn && pCt);
    if (!pStartup || !pShutdown || !pCms || !pCtn || !pCt) return;

    CHECK(pStartup(0x00020070, 0) == S_OK);

    /* 1. PresentationClock IMFShutdown + Session rate interfaces + shutdown GetService */
    void *sess = NULL;
    CHECK(pCms(NULL, &sess) == S_OK && sess != NULL);
    if (sess) {
        IMFMediaSessionVtbl_ *sv = *(IMFMediaSessionVtbl_ **)sess;
        void *rc = NULL, *rs = NULL, *gs = NULL, *clk = NULL, *sd = NULL;
        CHECK(sv->QI(sess, &kIID_IMFRateControl, &rc) == S_OK && rc != NULL);
        if (rc) ((IUnknown *)rc)->lpVtbl->Release((IUnknown *)rc);
        CHECK(sv->QI(sess, &kIID_IMFRateSupport, &rs) == S_OK && rs != NULL);
        if (rs) ((IUnknown *)rs)->lpVtbl->Release((IUnknown *)rs);

        CHECK(sv->GetClock(sess, &clk) == S_OK && clk != NULL);
        if (clk) {
            CHECK(((IUnknown *)clk)->lpVtbl->QueryInterface((IUnknown *)clk, &kIID_IMFShutdown, &sd) == S_OK && sd != NULL);
            if (sd) {
                DWORD st = 99;
                IMFShutdownVtbl_ *sdv = *(IMFShutdownVtbl_ **)sd;
                CHECK(sdv->GetShutdownStatus(sd, &st) == (HRESULT)0xC00D36B2 /* MF_E_INVALIDREQUEST */);
                CHECK(sv->Shutdown(sess) == S_OK);
                CHECK(sdv->GetShutdownStatus(sd, &st) == S_OK && st == 1);
                sdv->Release(sd);
            }
            ((IUnknown *)clk)->lpVtbl->Release((IUnknown *)clk);
        }
        CHECK(sv->QI(sess, &kIID_IMFGetService, &gs) == S_OK && gs != NULL);
        if (gs) {
            IMFGetServiceVtbl_ *gsv = *(IMFGetServiceVtbl_ **)gs;
            void *tmp = NULL;
            CHECK(gsv->GetService(gs, &kMF_RATE_CONTROL_SERVICE, &kIID_IMFRateSupport, &tmp) == (HRESULT)0xC00D3E85 /* MF_E_SHUTDOWN */);
            gsv->Release(gs);
        }
        sv->Release(sess);
    }

    /* 2. TopologyNode symmetric refcount (mf:topology UAF) */
    void *n1 = NULL, *n2 = NULL, *topo = NULL;
    CHECK(pCtn(1 /* SOURCESTREAM */, &n1) == S_OK && pCtn(0 /* OUTPUT */, &n2) == S_OK);
    if (n1 && n2) {
        IMFTopologyNodeVtbl_ *v1 = *(IMFTopologyNodeVtbl_ **)n1;
        IMFTopologyNodeVtbl_ *v2 = *(IMFTopologyNodeVtbl_ **)n2;
        CHECK(v1->ConnectOutput(n1, 0, n2, 1) == S_OK);
        CHECK(v1->Release(n1) == 1);
        CHECK(v2->Release(n2) == 1);
        DWORD nt = 99;
        CHECK(v2->GetNodeType(n2, &nt) == S_OK && nt == 0);
        CHECK(v1->Release(n1) == 0);
    }
    CHECK(pCtn(1, &n1) == S_OK && pCtn(0, &n2) == S_OK && pCt(&topo) == S_OK);
    if (n1 && n2 && topo) {
        IMFTopologyNodeVtbl_ *v1 = *(IMFTopologyNodeVtbl_ **)n1;
        IMFTopologyNodeVtbl_ *v2 = *(IMFTopologyNodeVtbl_ **)n2;
        IMFTopologyVtbl_ *tv = *(IMFTopologyVtbl_ **)topo;
        CHECK(tv->AddNode(topo, n1) == S_OK && tv->AddNode(topo, n2) == S_OK);
        CHECK(v1->ConnectOutput(n1, 0, n2, 1) == S_OK);
        CHECK(tv->Clear(topo) == S_OK);
        CHECK(v1->Release(n1) == 0);
        CHECK(v2->Release(n2) == 0);
        tv->Release(topo);
    }

    /* 2b. Topology::CloneFrom disconnects old connected nodes (no ref-cycle leak) */
    void *topo2 = NULL;
    CHECK(pCtn(1, &n1) == S_OK && pCtn(0, &n2) == S_OK && pCt(&topo) == S_OK && pCt(&topo2) == S_OK);
    if (n1 && n2 && topo && topo2) {
        IMFTopologyNodeVtbl_ *v1 = *(IMFTopologyNodeVtbl_ **)n1;
        IMFTopologyNodeVtbl_ *v2 = *(IMFTopologyNodeVtbl_ **)n2;
        IMFTopologyVtbl_ *tv = *(IMFTopologyVtbl_ **)topo;
        CHECK(tv->AddNode(topo, n1) == S_OK && tv->AddNode(topo, n2) == S_OK);
        CHECK(v1->ConnectOutput(n1, 0, n2, 1) == S_OK);
        CHECK(tv->CloneFrom(topo, topo2) == S_OK);
        CHECK(v1->Release(n1) == 0);
        CHECK(v2->Release(n2) == 0);
        tv->Release(topo);
        (*(IMFTopologyVtbl_ **)topo2)->Release(topo2);
    }

    /* 3. wmadec GetAttributes == E_NOTIMPL & mp3dmod IMediaObject (18-byte WAVEFORMATEX + Lock) */
    void *wma = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CWMADecMediaObject, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, &wma);
    if (hr == S_OK && wma) {
        IMFTransformVtbl_ *tv = *(IMFTransformVtbl_ **)wma;
        void *attrs = (void *)0x1;
        CHECK(tv->GetAttributes(wma, &attrs) == E_NOTIMPL && attrs == NULL);
        tv->Release(wma);
    }
    void *mp3 = NULL;
    hr = CoCreateInstance(&kCLSID_CMP3DecMediaObject, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaObject, &mp3);
    CHECK(hr == S_OK || hr == REGDB_E_CLASSNOTREG);
    if (hr == S_OK && mp3) {
        IMediaObjectVtbl_ *mv = *(IMediaObjectVtbl_ **)mp3;
        DWORD nin = 0, nout = 0;
        CHECK(mv->GetStreamCount(mp3, &nin, &nout) == S_OK && nin == 1 && nout == 1);
        DMO_MT_ mt;
        memset(&mt, 0, sizeof(mt));
        static const GUID kAudio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static const GUID kPcm   = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static const GUID kWfx   = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
        struct __attribute__((packed)) { WORD tag, ch; DWORD sr, abps; WORD ba, bps, cb; } wfx = {
            1, 2, 44100, 176400, 4, 16, 0
        };
        mt.majortype = kAudio;
        mt.subtype = kPcm;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 4;
        mt.formattype = kWfx;
        mt.cbFormat = sizeof(wfx);
        mt.pbFormat = (BYTE *)&wfx;
        HRESULT shr = mv->SetOutputType(mp3, 0, &mt, 1 /* DMO_SET_TYPEF_TEST_ONLY */);
        CHECK(shr == S_OK || shr == (HRESULT)0x80040203 /* DMO_E_TYPE_NOT_SET */ || shr == (HRESULT)0x80040205 /* DMO_E_TYPE_NOT_ACCEPTED */);
        CHECK(mv->Lock(mp3, 1) == S_OK && mv->Lock(mp3, 0) == S_OK && mv->Lock(mp3, 0) == S_OK);
        mv->Release(mp3);
    }

    pShutdown();
}

/* 4. Custom application IMFMediaSource -> MFCreateSourceReaderFromMediaSource */
struct app_source {
    void **vtbl;
    LONG refs;
    void *pd;
    int shutdown_calls;
};
static HRESULT WINAPI app_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IMFMediaSource)) {
        InterlockedIncrement(&((struct app_source *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI app_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct app_source *)self)->refs); }
static ULONG WINAPI app_release(void *self) { return (ULONG)InterlockedDecrement(&((struct app_source *)self)->refs); }
static HRESULT WINAPI app_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI app_get_chars(void *self, DWORD *c) { (void)self; *c = 0; return S_OK; }
static HRESULT WINAPI app_create_pd(void *self, void **out)
{
    struct app_source *s = (struct app_source *)self;
    *out = s->pd;
    if (s->pd) ((IUnknown *)s->pd)->lpVtbl->AddRef((IUnknown *)s->pd);
    return s->pd ? S_OK : E_FAIL;
}
static HRESULT WINAPI app_shutdown(void *self)
{
    ((struct app_source *)self)->shutdown_calls++;
    return S_OK;
}

static void test_mfreadwrite_app_source(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(mfp && mfrw);
    if (!mfp || !mfrw) return;
    typedef HRESULT (WINAPI *cmt_t)(void **);
    typedef HRESULT (WINAPI *csd_t)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *cpd_t)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *csrms_t)(void *, void *, void **);
    cmt_t pCmt = (cmt_t)(void *)GetProcAddress(mfp, "MFCreateMediaType");
    csd_t pCsd = (csd_t)(void *)GetProcAddress(mfp, "MFCreateStreamDescriptor");
    cpd_t pCpd = (cpd_t)(void *)GetProcAddress(mfp, "MFCreatePresentationDescriptor");
    csrms_t pCsrms = (csrms_t)(void *)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
    CHECK(pCmt && pCsd && pCpd && pCsrms);
    if (!pCmt || !pCsd || !pCpd || !pCsrms) return;

    void *mt = NULL, *sd = NULL, *pd = NULL;
    CHECK(pCmt(&mt) == S_OK && mt != NULL);
    CHECK(mt && pCsd(0, 1, &mt, &sd) == S_OK && sd != NULL);
    CHECK(sd && pCpd(1, &sd, &pd) == S_OK && pd != NULL);
    if (sd) ((IUnknown *)sd)->lpVtbl->Release((IUnknown *)sd);
    if (mt) ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
    static void *vtbl[13];
    vtbl[0] = (void *)app_qi; vtbl[1] = (void *)app_addref; vtbl[2] = (void *)app_release;
    vtbl[3] = (void *)app_stub; vtbl[4] = (void *)app_stub; vtbl[5] = (void *)app_stub; vtbl[6] = (void *)app_stub;
    vtbl[7] = (void *)app_get_chars; vtbl[8] = (void *)app_create_pd;
    vtbl[9] = (void *)app_stub; vtbl[10] = (void *)app_stub; vtbl[11] = (void *)app_stub; vtbl[12] = (void *)app_shutdown;
    struct app_source src = { vtbl, 1, pd, 0 };

    void *reader = NULL;
    CHECK(pCsrms(&src, NULL, &reader) == S_OK && reader != NULL);
    if (reader) {
        void *ex = NULL;
        CHECK(((IUnknown *)reader)->lpVtbl->QueryInterface((IUnknown *)reader, &kIID_IMFSourceReaderEx, &ex) == S_OK && ex != NULL);
        if (ex) ((IUnknown *)ex)->lpVtbl->Release((IUnknown *)ex);
        ((IUnknown *)reader)->lpVtbl->Release((IUnknown *)reader);
    }
    if (pd) ((IUnknown *)pd)->lpVtbl->Release((IUnknown *)pd);

    /* Failed GenericSourceReader::init() must NOT call source->Shutdown() */
    struct app_source fail_src = { src.vtbl, 1, NULL, 0 };
    void *fail_reader = (void *)0x1;
    CHECK(pCsrms(&fail_src, NULL, &fail_reader) == E_FAIL && fail_reader == NULL);
    CHECK(fail_src.shutdown_calls == 0);
}

/* 5. rtworkq: pending scheduled item refcount preserved on RtwqShutdown */
static void test_rtworkq_shutdown_ref(void)
{
    HMODULE rtw = LoadLibraryA("rtworkq.dll");
    CHECK(rtw != NULL);
    if (!rtw) return;
    typedef HRESULT (WINAPI *su_t)(void);
    typedef HRESULT (WINAPI *car_t)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *swi_t)(void *, LONGLONG, ULONGLONG *);
    su_t pSu = (su_t)(void *)GetProcAddress(rtw, "RtwqStartup");
    su_t pSd = (su_t)(void *)GetProcAddress(rtw, "RtwqShutdown");
    car_t pCar = (car_t)(void *)GetProcAddress(rtw, "RtwqCreateAsyncResult");
    swi_t pSwi = (swi_t)(void *)GetProcAddress(rtw, "RtwqScheduleWorkItem");
    CHECK(pSu && pSd && pCar && pSwi);
    if (!pSu || !pSd || !pCar || !pSwi) return;

    CHECK(pSu() == S_OK);
    void *res = NULL;
    CHECK(pCar(NULL, NULL, NULL, &res) == S_OK && res != NULL);
    if (res) {
        ULONGLONG key = 0;
        CHECK(pSwi(res, -5000, &key) == S_OK);
        CHECK(pSd() == S_OK);
        CHECK(((IUnknown *)res)->lpVtbl->Release((IUnknown *)res) == 1);
        CHECK(((IUnknown *)res)->lpVtbl->Release((IUnknown *)res) == 0);
    } else {
        pSd();
    }
}

/* 6. crypt32: PFXImportCertStore(NULL) -> ERROR_INVALID_PARAMETER */
static void test_crypt32_pfx(void)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL);
    if (!c32) return;
    typedef void *(WINAPI *pfx_t)(void *, const WCHAR *, DWORD);
    pfx_t pPfx = (pfx_t)(void *)GetProcAddress(c32, "PFXImportCertStore");
    CHECK(pPfx != NULL);
    if (!pPfx) return;
    SetLastError(0xdeadbeef);
    CHECK(pPfx(NULL, NULL, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* 7 & 8. WinRT Windows.Foundation.Uri, PackageManager, InMemoryRandomAccessStream */
typedef void *HSTRING_;
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *ActivateInstance)(void *, void **);
} IActFactoryVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *CreateUri)(void *, HSTRING_, void **);
} IUriFactoryVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *get_AbsoluteUri)(void *, HSTRING_ *);
    void *get_DisplayUri, *get_Domain;
    HRESULT (WINAPI *get_Extension)(void *, HSTRING_ *);
    void *get_Fragment, *get_Host, *get_Password, *get_Path, *get_Query, *get_QueryParsed, *get_RawUri;
    HRESULT (WINAPI *get_SchemeName)(void *, HSTRING_ *);
} IUriVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *AddPackageAsync)(void *, void *, void *, DWORD, void **);
    void *UpdatePackageAsync, *RemovePackageAsync, *StagePackageAsync;
    HRESULT (WINAPI *RegisterPackageAsync)(void *, void *, void *, DWORD, void **);
} IPkgMgrVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *ReadAsync)(void *, void *, UINT32, UINT32, void **);
} IInStreamVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *WriteAsync)(void *, void *, void **);
} IOutStreamVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *Create)(void *, UINT32, void **);
} IBufFactoryVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *get_Id)(void *, UINT32 *);
    HRESULT (WINAPI *get_Status)(void *, int *);
    HRESULT (WINAPI *get_ErrorCode)(void *, HRESULT *);
} IAsyncInfoVtbl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    void *CreateFromFile, *CreateFromUri;
    HRESULT (WINAPI *CreateFromStream)(void *, void *, void **);
} IRasRefStaticsVtbl_;

static void test_winrt_uri_and_storage(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL);
    if (!cb) return;
    typedef HRESULT (WINAPI *roinit_t)(int);
    typedef void (WINAPI *rouninit_t)(void);
    typedef HRESULT (WINAPI *roaf_t)(HSTRING_, const GUID *, void **);
    typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_);
    typedef LPCWSTR (WINAPI *wgrb_t)(HSTRING_, UINT32 *);
    roinit_t pRoInit = (roinit_t)(void *)GetProcAddress(cb, "RoInitialize");
    rouninit_t pRoUninit = (rouninit_t)(void *)GetProcAddress(cb, "RoUninitialize");
    roaf_t pRoAf = (roaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    wcs_t pWcs = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWds = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    wgrb_t pWgrb = (wgrb_t)(void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    CHECK(pRoInit && pRoUninit && pRoAf && pWcs && pWds && pWgrb);
    if (!pRoInit || !pRoUninit || !pRoAf || !pWcs || !pWds || !pWgrb) return;

    pRoInit(1);

    /* Windows.Foundation.Uri */
    HSTRING_ cls = NULL, s = NULL;
    void *af = NULL, *uf = NULL, *uri = NULL;
    CHECK(pWcs(L"Windows.Foundation.Uri", 22, &cls) == S_OK);
    CHECK(pRoAf(cls, &kIID_IActivationFactory, &af) == S_OK && af != NULL);
    pWds(cls);
    if (af) {
        CHECK(((IUnknown *)af)->lpVtbl->QueryInterface((IUnknown *)af, &kIID_IUriRuntimeClassFactory, &uf) == S_OK && uf != NULL);
        ((IUnknown *)af)->lpVtbl->Release((IUnknown *)af);
    }
    if (uf) {
        static const WCHAR ustr[] = L"file:///C:/test/appxmanifest.xml";
        CHECK(pWcs(ustr, 32, &s) == S_OK);
        CHECK((*(IUriFactoryVtbl_ **)uf)->CreateUri(uf, s, &uri) == S_OK && uri != NULL);
        pWds(s);
        ((IUnknown *)uf)->lpVtbl->Release((IUnknown *)uf);
    }
    if (uri) {
        IUriVtbl_ *uv = *(IUriVtbl_ **)uri;
        HSTRING_ sch = NULL, ext = NULL;
        CHECK(uv->get_SchemeName(uri, &sch) == S_OK && sch != NULL);
        CHECK(sch && lstrcmpW(pWgrb(sch, NULL), L"file") == 0);
        if (sch) pWds(sch);
        CHECK(uv->get_Extension(uri, &ext) == S_OK && ext != NULL);
        CHECK(ext && lstrcmpW(pWgrb(ext, NULL), L".xml") == 0);
        if (ext) pWds(ext);

        /* PackageManager: AddPackageAsync(DevelopmentMode) -> E_INVALIDARG; RegisterPackageAsync -> S_OK + op */
        void *pmaf = NULL, *pm = NULL, *pmi = NULL;
        CHECK(pWcs(L"Windows.Management.Deployment.PackageManager", 44, &cls) == S_OK);
        CHECK(pRoAf(cls, &kIID_IActivationFactory, &pmaf) == S_OK && pmaf != NULL);
        pWds(cls);
        if (pmaf) {
            CHECK((*(IActFactoryVtbl_ **)pmaf)->ActivateInstance(pmaf, &pm) == S_OK && pm != NULL);
            ((IUnknown *)pmaf)->lpVtbl->Release((IUnknown *)pmaf);
        }
        if (pm) {
            CHECK(((IUnknown *)pm)->lpVtbl->QueryInterface((IUnknown *)pm, &kIID_IPackageManager, &pmi) == S_OK && pmi != NULL);
            ((IUnknown *)pm)->lpVtbl->Release((IUnknown *)pm);
        }
        if (pmi) {
            IPkgMgrVtbl_ *pmv = *(IPkgMgrVtbl_ **)pmi;
            void *op = NULL;
            CHECK(pmv->AddPackageAsync(pmi, uri, NULL, 2 /* DevelopmentMode */, &op) == E_INVALIDARG);
            CHECK(pmv->RegisterPackageAsync(pmi, uri, NULL, 2, &op) == S_OK && op != NULL);
            if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
            pmv->Release(pmi);
        }
        uv->Release(uri);
    }

    /* Windows.Storage.Streams: RandomAccessStreamReference + InMemoryRandomAccessStream */
    void *rraf = NULL, *rrs = NULL, *rr = NULL;
    CHECK(pWcs(L"Windows.Storage.Streams.RandomAccessStreamReference", 51, &cls) == S_OK);
    CHECK(pRoAf(cls, &kIID_IActivationFactory, &rraf) == S_OK && rraf != NULL);
    pWds(cls);
    if (rraf) {
        CHECK(((IUnknown *)rraf)->lpVtbl->QueryInterface((IUnknown *)rraf, &kIID_IRasRefStatics, &rrs) == S_OK && rrs != NULL);
        ((IUnknown *)rraf)->lpVtbl->Release((IUnknown *)rraf);
    }
    if (rrs) {
        CHECK((*(IRasRefStaticsVtbl_ **)rrs)->CreateFromStream(rrs, NULL, &rr) == E_POINTER && rr == NULL);
        ((IUnknown *)rrs)->lpVtbl->Release((IUnknown *)rrs);
    }

    void *imaf = NULL, *im = NULL, *ins = NULL, *outs = NULL, *baf = NULL, *bf = NULL, *buf = NULL;
    CHECK(pWcs(L"Windows.Storage.Streams.InMemoryRandomAccessStream", 50, &cls) == S_OK);
    CHECK(pRoAf(cls, &kIID_IActivationFactory, &imaf) == S_OK && imaf != NULL);
    pWds(cls);
    if (imaf) {
        CHECK((*(IActFactoryVtbl_ **)imaf)->ActivateInstance(imaf, &im) == S_OK && im != NULL);
        ((IUnknown *)imaf)->lpVtbl->Release((IUnknown *)imaf);
    }
    CHECK(pWcs(L"Windows.Storage.Streams.Buffer", 30, &cls) == S_OK);
    CHECK(pRoAf(cls, &kIID_IActivationFactory, &baf) == S_OK && baf != NULL);
    pWds(cls);
    if (baf) {
        CHECK(((IUnknown *)baf)->lpVtbl->QueryInterface((IUnknown *)baf, &kIID_IBufferFactory, &bf) == S_OK && bf != NULL);
        ((IUnknown *)baf)->lpVtbl->Release((IUnknown *)baf);
    }
    if (bf) {
        CHECK((*(IBufFactoryVtbl_ **)bf)->Create(bf, 16, &buf) == S_OK && buf != NULL);
        ((IUnknown *)bf)->lpVtbl->Release((IUnknown *)bf);
    }
    if (im && buf) {
        CHECK(((IUnknown *)im)->lpVtbl->QueryInterface((IUnknown *)im, &kIID_IInputStream, &ins) == S_OK && ins != NULL);
        CHECK(((IUnknown *)im)->lpVtbl->QueryInterface((IUnknown *)im, &kIID_IOutputStream, &outs) == S_OK && outs != NULL);
        if (outs) {
            void *wop = (void *)0x1;
            CHECK((*(IOutStreamVtbl_ **)outs)->WriteAsync(outs, NULL, &wop) == E_POINTER && wop == NULL);
            ((IUnknown *)outs)->lpVtbl->Release((IUnknown *)outs);
        }
        if (ins) {
            void *rop = (void *)0x1;
            CHECK((*(IInStreamVtbl_ **)ins)->ReadAsync(ins, NULL, 1, 0, &rop) == E_POINTER && rop == NULL);
            /* count > capacity must return S_OK with Error-status async op (ErrorCode == E_INVALIDARG) */
            CHECK((*(IInStreamVtbl_ **)ins)->ReadAsync(ins, buf, 20, 0, &rop) == S_OK && rop != NULL);
            if (rop) {
                void *ai = NULL;
                CHECK(((IUnknown *)rop)->lpVtbl->QueryInterface((IUnknown *)rop, &kIID_IAsyncInfo, &ai) == S_OK && ai != NULL);
                if (ai) {
                    IAsyncInfoVtbl_ *aiv = *(IAsyncInfoVtbl_ **)ai;
                    int st = -1; HRESULT ec = S_OK;
                    CHECK(aiv->get_Status(ai, &st) == S_OK && st == 3 /* Error */);
                    CHECK(aiv->get_ErrorCode(ai, &ec) == S_OK && ec == E_INVALIDARG);
                    aiv->Release(ai);
                }
                ((IUnknown *)rop)->lpVtbl->Release((IUnknown *)rop);
            }
            ((IUnknown *)ins)->lpVtbl->Release((IUnknown *)ins);
        }
    }
    if (buf) ((IUnknown *)buf)->lpVtbl->Release((IUnknown *)buf);
    if (im) ((IUnknown *)im)->lpVtbl->Release((IUnknown *)im);

    pRoUninit();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_mf_session_and_topology();
    test_mfreadwrite_app_source();
    test_rtworkq_shutdown_ref();
    test_crypt32_pfx();
    test_winrt_uri_and_storage();
    CoUninitialize();
    if (fails) {
        printf("CRASH_SWEEP_635 FAIL (%d)\n", fails);
        return 1;
    }
    printf("CRASH_SWEEP_635 OK\n");
    return 0;
}
