/*
 * Focused regression tests for Bug Hunt 55 P1/P2 Perf, Lock & Unbounded-Read Wave:
 *   H55-PRF-03: Zero-libm branchless fast_tanhf in DSound DistortionCore::process & fast_sincos in ModCore::process
 *   H55-PRF-06: Shared ScopedRdLock fast-path + stale-prune upgrade in D3DKMTQueryResourceInfo /
 *               D3DKMTGetSharedResourceAdapterLuid; 16 pure-read JetGet* exports on ScopedRdLock in esent.cpp
 *   H55-PRF-07: Kept-FD dynamic pread + single-pass /proc/meminfo in pdh.cpp; kept-FD family-split SNMP in iphlpapi.cpp
 *   H55-PRF-09: Off-lock sysfs & /dev/hidraw scanning + generation-gated publish in tt_hid_refresh (hid.cpp)
 *   H55-UNI-02: Dynamic tt_getline_str / getline (no fixed fgets caps) across amd_adl, devenum, kuser,
 *               ntdll_sysinfo, powrprof, cpu_topo.h, xinput
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS_ 0
#define ST_INVALID_HANDLE_ ((NTSTATUS_)0xC0000008L)

/* ---- 1. H55-PRF-03: DSound Distortion & Chorus/Flanger DMO zero-libm process() ---- */
static const GUID CLSID_DSFX_DISTORTION_ = { 0xEF114C90, 0xCD1D, 0x484E, { 0x96, 0xE5, 0x09, 0xCF, 0xAF, 0x91, 0x2A, 0x21 } };
static const GUID CLSID_DSFX_CHORUS_     = { 0xEFE6629C, 0x81F7, 0x4281, { 0xBD, 0x91, 0xC9, 0xD6, 0x04, 0xA9, 0x5A, 0xF6 } };
static const GUID CLSID_DSFX_FLANGER_    = { 0xEFCA3D92, 0xDFD8, 0x4672, { 0xA6, 0x03, 0x74, 0x20, 0x89, 0x4B, 0xAD, 0x98 } };
static const GUID IID_IMediaObject_      = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID IID_IMediaObjectInPlace_ = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID IID_IDSFXDistortion_   = { 0x8ECF4326, 0x455F, 0x4D8B, { 0xBD, 0xA9, 0x8D, 0x5D, 0x3E, 0x9E, 0x3E, 0x0B } };
static const GUID IID_IDSFXChorus_       = { 0x880842E3, 0x145F, 0x43E6, { 0xA9, 0x34, 0xA7, 0x18, 0x06, 0xE5, 0x05, 0x47 } };
static const GUID MEDIATYPE_Audio_       = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MEDIASUBTYPE_IEEE_FLOAT_ = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID FORMAT_WaveFormatEx_   = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };

typedef struct {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WFX_;

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_;

typedef struct {
    float fGain, fEdge, fPostEQCenterFrequency, fPostEQBandwidth, fPreLowpassCutoff;
} DSFX_DIST_;

typedef struct {
    float fWetDryMix, fDepth, fFeedback, fFrequency;
    LONG lWaveform;
    float fDelay;
    LONG lPhase;
} DSFX_CHORUS_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(void *, DWORD, DWORD, DMO_MT_ *);
    HRESULT (WINAPI *GetOutputType)(void *, DWORD, DWORD, DMO_MT_ *);
    HRESULT (WINAPI *SetInputType)(void *, DWORD, const DMO_MT_ *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, const DMO_MT_ *, DWORD);
} MO_VTBL_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Process)(void *, ULONG, BYTE *, LONGLONG, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetLatency)(void *, LONGLONG *);
} MOIP_VTBL_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAllParameters)(void *, const void *);
    HRESULT (WINAPI *GetAllParameters)(void *, void *);
} FX_VTBL_;

typedef HRESULT (WINAPI *PFN_CoInitializeEx)(void *, DWORD);
typedef void (WINAPI *PFN_CoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);

static void test_dsound_fx_fastmath(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ole != NULL && ds != NULL, "load ole32/dsound");
    if (!ole || !ds) return;
    PFN_CoInitializeEx pCoInit = (PFN_CoInitializeEx)(void *)GetProcAddress(ole, "CoInitializeEx");
    PFN_CoUninitialize pCoUninit = (PFN_CoUninitialize)(void *)GetProcAddress(ole, "CoUninitialize");
    PFN_CoCreateInstance pCoCreate = (PFN_CoCreateInstance)(void *)GetProcAddress(ole, "CoCreateInstance");
    CHECK(pCoInit && pCoUninit && pCoCreate, "ole32 exports");
    if (!pCoInit || !pCoUninit || !pCoCreate) return;
    pCoInit(NULL, 0);

    WFX_ w = { 3 /* IEEE_FLOAT */, 2, 48000, 48000 * 8, 8, 32, 0 };
    DMO_MT_ mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Audio_;
    mt.subtype = MEDIASUBTYPE_IEEE_FLOAT_;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 8;
    mt.formattype = FORMAT_WaveFormatEx_;
    mt.cbFormat = sizeof w;
    mt.pbFormat = (BYTE *)&w;

    /* Distortion: test both soft range and hard-clamped drive (>4.97) + odd symmetry */
    void *mo = NULL, *ip = NULL, *fx = NULL;
    HRESULT hr = pCoCreate(&CLSID_DSFX_DISTORTION_, NULL, 1, &IID_IMediaObject_, &mo);
    CHECK(hr == S_OK && mo != NULL, "CoCreateInstance Distortion hr=0x%08lx", (unsigned long)hr);
    if (mo) {
        const MO_VTBL_ *mv = *(const MO_VTBL_ **)mo;
        CHECK(mv->SetInputType(mo, 0, &mt, 0) == S_OK, "Distortion SetInputType");
        CHECK(mv->SetOutputType(mo, 0, &mt, 0) == S_OK, "Distortion SetOutputType");
        CHECK(mv->QueryInterface(mo, &IID_IMediaObjectInPlace_, &ip) == S_OK && ip, "Distortion QI InPlace");
        CHECK(mv->QueryInterface(mo, &IID_IDSFXDistortion_, &fx) == S_OK && fx, "Distortion QI FX");
        if (fx && ip) {
            const FX_VTBL_ *fv = *(const FX_VTBL_ **)fx;
            const MOIP_VTBL_ *iv = *(const MOIP_VTBL_ **)ip;
            DSFX_DIST_ dp = { 0.0f, 100.0f, 2400.0f, 2400.0f, 8000.0f }; /* drive = 31.0 -> exercises clamp */
            CHECK(fv->SetAllParameters(fx, &dp) == S_OK, "Distortion SetAllParameters");
            float buf[512 * 2];
            for (int i = 0; i < 512; i++) {
                float s = (i < 256) ? (float)i * 0.02f : -((float)(i - 256) * 0.02f);
                buf[i * 2 + 0] = s;
                buf[i * 2 + 1] = -s; /* opposite polarity on R channel */
            }
            CHECK(iv->Process(ip, sizeof buf, (BYTE *)buf, 0, 0) == S_OK, "Distortion Process");
            int nonzero = 0, bad = 0;
            float max_asym = 0.0f;
            for (int i = 0; i < 512; i++) {
                float l = buf[i * 2 + 0], r = buf[i * 2 + 1];
                if (!isfinite(l) || !isfinite(r) || fabsf(l) > 4.0f || fabsf(r) > 4.0f) bad++;
                if (fabsf(l) > 1e-4f) nonzero++;
                float asym = fabsf(l + r);
                if (asym > max_asym) max_asym = asym;
            }
            CHECK(bad == 0 && nonzero > 100 && max_asym < 1e-5f,
                  "Distortion output bad=%d nonzero=%d max_asym=%g", bad, nonzero, max_asym);
        }
        if (fx) (*(const FX_VTBL_ **)fx)->Release(fx);
        if (ip) (*(const MOIP_VTBL_ **)ip)->Release(ip);
        mv->Release(mo);
    }

    /* Chorus + Flanger sine-LFO (exercises fast_sincos + phase wrap) */
    const GUID *mods[2] = { &CLSID_DSFX_CHORUS_, &CLSID_DSFX_FLANGER_ };
    for (int m = 0; m < 2; m++) {
        mo = ip = fx = NULL;
        hr = pCoCreate(mods[m], NULL, 1, &IID_IMediaObject_, &mo);
        CHECK(hr == S_OK && mo != NULL, "CoCreateInstance Mod[%d] hr=0x%08lx", m, (unsigned long)hr);
        if (!mo) continue;
        const MO_VTBL_ *mv = *(const MO_VTBL_ **)mo;
        CHECK(mv->SetInputType(mo, 0, &mt, 0) == S_OK, "Mod[%d] SetInputType", m);
        CHECK(mv->SetOutputType(mo, 0, &mt, 0) == S_OK, "Mod[%d] SetOutputType", m);
        CHECK(mv->QueryInterface(mo, &IID_IMediaObjectInPlace_, &ip) == S_OK && ip, "Mod[%d] QI InPlace", m);
        if (m == 0 && mv->QueryInterface(mo, &IID_IDSFXChorus_, &fx) == S_OK && fx) {
            DSFX_CHORUS_ cp = { 50.0f, 50.0f, 25.0f, 10.0f, 1 /* SINE */, 4.0f, 3 };
            CHECK((*(const FX_VTBL_ **)fx)->SetAllParameters(fx, &cp) == S_OK, "Chorus SetAllParameters");
            (*(const FX_VTBL_ **)fx)->Release(fx);
        }
        if (ip) {
            const MOIP_VTBL_ *iv = *(const MOIP_VTBL_ **)ip;
            float buf[2048 * 2];
            int bad = 0, nonzero = 0;
            for (int blk = 0; blk < 4; blk++) {
                for (int i = 0; i < 2048; i++) {
                    float v = sinf((float)(blk * 2048 + i) * 0.05f) * 0.5f;
                    buf[i * 2 + 0] = v;
                    buf[i * 2 + 1] = v;
                }
                CHECK(iv->Process(ip, sizeof buf, (BYTE *)buf, 0, 0) == S_OK, "Mod[%d] Process blk=%d", m, blk);
                for (int i = 0; i < 4096; i++) {
                    if (!isfinite(buf[i]) || fabsf(buf[i]) > 4.0f) bad++;
                    if (fabsf(buf[i]) > 1e-4f) nonzero++;
                }
            }
            CHECK(bad == 0 && nonzero > 1000, "Mod[%d] output bad=%d nonzero=%d", m, bad, nonzero);
            iv->Release(ip);
        }
        mv->Release(mo);
    }

    pCoUninit();
}

/* ---- 2. H55-PRF-06: D3DKMT shared-resource read-lock fast path + stale upgrade ---- */
typedef NTSTATUS_ (WINAPI *kmt_fn_t)(void *);
typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO_;
typedef struct { UINT NumAdapters; KMT_ADAPTERINFO_ Adapters[16]; } KMT_ENUMADAPTERS_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct { union { UINT hAdapter; void *pAdapter; }; UINT Flags, hDevice; void *pCommandBuffer; UINT CommandBufferSize; void *pAllocationList; UINT AllocationListSize; void *pPatchLocationList; UINT PatchLocationListSize; } KMT_CREATEDEV_;
typedef struct { UINT hDevice; } KMT_DESTROYDEV_;
typedef struct { UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT VidPnSourceId; UINT Flags; } KMT_ALLOCINFO1_;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData; UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCINFO1_ *pAllocationInfo;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC_;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; } KMT_DESTROYALLOC_;
typedef struct {
    UINT hDevice, hGlobalShare;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize, ResourcePrivateDriverDataSize, NumAllocations;
} KMT_QRESINFO_;
typedef struct { UINT hGlobalShare; HANDLE hNtHandle; LUID AdapterLuid; } KMT_GETLUID_;

typedef struct {
    kmt_fn_t pQueryRes;
    kmt_fn_t pGetLuid;
    UINT hDevice;
    UINT hGlobalShare;
    volatile LONG stop;
    volatile LONG bad;
    volatile LONG ok;
} kmt_race_ctx;

static DWORD WINAPI kmt_reader_thread(void *arg)
{
    kmt_race_ctx *c = (kmt_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        KMT_QRESINFO_ qr;
        memset(&qr, 0, sizeof qr);
        qr.hDevice = c->hDevice;
        qr.hGlobalShare = c->hGlobalShare;
        if (c->pQueryRes(&qr) != ST_SUCCESS_ || qr.NumAllocations != 1)
            InterlockedIncrement(&c->bad);
        else
            InterlockedIncrement(&c->ok);

        KMT_GETLUID_ gl;
        memset(&gl, 0, sizeof gl);
        gl.hGlobalShare = c->hGlobalShare;
        if (c->pGetLuid(&gl) != ST_SUCCESS_ || (gl.AdapterLuid.LowPart == 0 && gl.AdapterLuid.HighPart == 0))
            InterlockedIncrement(&c->bad);
        else
            InterlockedIncrement(&c->ok);
    }
    return 0;
}

static void test_d3dkmt_shared_rdlock(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL, "load gdi32");
    if (!g) return;
    kmt_fn_t pEnum       = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn_t pClose      = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn_t pCreateDev  = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn_t pDestroyDev = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn_t pCreateAlloc = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTCreateAllocation");
    kmt_fn_t pDestroyAlloc = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTDestroyAllocation");
    kmt_fn_t pQueryRes   = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    kmt_fn_t pGetLuid    = (kmt_fn_t)(void *)GetProcAddress(g, "D3DKMTGetSharedResourceAdapterLuid");
    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pCreateAlloc && pDestroyAlloc && pQueryRes && pGetLuid,
          "D3DKMT exports missing");
    if (!pEnum || !pCreateDev || !pCreateAlloc || !pQueryRes || !pGetLuid) return;

    KMT_ENUMADAPTERS_ ea;
    memset(&ea, 0, sizeof ea);
    CHECK(pEnum(&ea) == ST_SUCCESS_ && ea.NumAdapters >= 1, "D3DKMTEnumAdapters n=%u", ea.NumAdapters);
    if (ea.NumAdapters < 1) return;

    KMT_CREATEDEV_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS_ && cd.hDevice != 0, "D3DKMTCreateDevice");
    if (!cd.hDevice) goto out_close;

    char rt[8] = "H55_RT1";
    char drv[8] = "H55_DRV";
    KMT_ALLOCINFO1_ ai;
    memset(&ai, 0, sizeof ai);
    ai.pPrivateDriverData = drv;
    ai.PrivateDriverDataSize = sizeof drv;
    KMT_CREATEALLOC_ ca;
    memset(&ca, 0, sizeof ca);
    ca.hDevice = cd.hDevice;
    ca.pPrivateRuntimeData = rt;
    ca.PrivateRuntimeDataSize = sizeof rt;
    ca.pPrivateDriverData = drv;
    ca.PrivateDriverDataSize = sizeof drv;
    ca.NumAllocations = 1;
    ca.pAllocationInfo = &ai;
    ca.Flags = 3; /* CreateResource | CreateShared */
    CHECK(pCreateAlloc(&ca) == ST_SUCCESS_ && ca.hResource != 0 && ca.hGlobalShare != 0,
          "D3DKMTCreateAllocation shared");
    if (ca.hGlobalShare) {
        kmt_race_ctx rc = { pQueryRes, pGetLuid, cd.hDevice, ca.hGlobalShare, 0, 0, 0 };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, kmt_reader_thread, &rc, 0, NULL);
        Sleep(30);
        InterlockedExchange(&rc.stop, 1);
        for (int i = 0; i < 4; i++) if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
        CHECK(rc.bad == 0 && rc.ok > 40, "D3DKMT concurrent readers bad=%ld ok=%ld", rc.bad, rc.ok);

        /* Destroy resource so weak_ptr expires, then exercise ScopedRdLock -> ScopedWrLock stale-prune upgrade */
        KMT_DESTROYALLOC_ da = { cd.hDevice, ca.hResource, NULL, 0 };
        CHECK(pDestroyAlloc(&da) == ST_SUCCESS_, "D3DKMTDestroyAllocation");

        KMT_QRESINFO_ qr;
        memset(&qr, 0, sizeof qr);
        qr.hDevice = cd.hDevice;
        qr.hGlobalShare = ca.hGlobalShare;
        CHECK(pQueryRes(&qr) == ST_INVALID_HANDLE_, "stale D3DKMTQueryResourceInfo st=0x%08lx", (unsigned long)pQueryRes(&qr));

        KMT_GETLUID_ gl;
        memset(&gl, 0, sizeof gl);
        gl.hGlobalShare = ca.hGlobalShare;
        CHECK(pGetLuid(&gl) == ST_INVALID_HANDLE_, "stale D3DKMTGetSharedResourceAdapterLuid");
    }

    KMT_DESTROYDEV_ dd = { cd.hDevice };
    pDestroyDev(&dd);
out_close:
    for (UINT i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ cl = { ea.Adapters[i].hAdapter };
        pClose(&cl);
    }
}

/* ---- 3. H55-PRF-06: ESENT 16 pure-read JetGet* exports on ScopedRdLock ---- */
typedef LONG (WINAPI *PFN_JetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *PFN_JetTerm)(ULONG_PTR);
typedef LONG (WINAPI *PFN_JetSetSystemParameterW)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, const WCHAR *);
typedef LONG (WINAPI *PFN_JetGetSystemParameterW)(ULONG_PTR, ULONG_PTR, ULONG, ULONG_PTR *, WCHAR *, ULONG);
typedef LONG (WINAPI *PFN_JetInit2)(ULONG_PTR *, ULONG);
typedef LONG (WINAPI *PFN_JetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *PFN_JetEndSession)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *PFN_JetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *PFN_JetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *PFN_JetCloseTable)(ULONG_PTR, ULONG_PTR);
typedef struct { ULONG cbStruct, columnid, coltyp; WORD wCountry, langid, cp, wCollate; ULONG cbMax, grbit; } JET_COLDEF_;
typedef struct { ULONG cbStruct, columnid, coltyp; WORD wCountry, langid, cp, wCollate; ULONG cbMax, grbit; WCHAR szBaseTableName[256], szBaseColumnName[256]; } JET_COLBASEW_;
typedef struct {
    ULONG cbStruct; ULONG_PTR tableid; ULONG cRecord;
    ULONG columnidPresentationOrder, columnidcolumnname, columnidcolumnid, columnidcoltyp;
    ULONG columnidCountry, columnidLangid, columnidCp, columnidCollate, columnidcbMax, columnidgrbit;
    ULONG columnidDefault, columnidBaseTableName, columnidBaseColumnName, columnidDefinitionName;
} JET_COLLIST_;
typedef LONG (WINAPI *PFN_JetAddColumnW)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JET_COLDEF_ *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *PFN_JetGetTableColumnInfoW)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetInstanceMiscInfo)(ULONG_PTR, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetVersion)(ULONG_PTR, ULONG *);
typedef LONG (WINAPI *PFN_JetGetSessionInfo)(ULONG_PTR, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetSetMaxDatabaseSize)(ULONG_PTR, ULONG, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetMaxDatabaseSize)(ULONG_PTR, ULONG, ULONG *, ULONG);
typedef LONG (WINAPI *PFN_JetGetDatabaseInfoW)(ULONG_PTR, ULONG, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetDatabaseInfoA)(ULONG_PTR, ULONG, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetTableInfoW)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetTableInfoA)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetTableIndexInfoW)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetObjectInfoW)(ULONG_PTR, ULONG, ULONG, const WCHAR *, const WCHAR *, void *, ULONG, ULONG);
typedef LONG (WINAPI *PFN_JetGetCounter)(ULONG_PTR, ULONG, ULONG *);
typedef LONG (WINAPI *PFN_JetSetResourceParam)(ULONG_PTR, ULONG, ULONG, ULONG_PTR);
typedef LONG (WINAPI *PFN_JetGetResourceParam)(ULONG_PTR, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *PFN_JetOSSnapshotPrepare)(ULONG_PTR *, ULONG);
typedef LONG (WINAPI *PFN_JetOSSnapshotFreezeW)(ULONG_PTR, ULONG *, void **, ULONG);
typedef LONG (WINAPI *PFN_JetOSSnapshotGetFreezeInfoW)(ULONG_PTR, ULONG *, void **, ULONG);
typedef LONG (WINAPI *PFN_JetOSSnapshotThaw)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *PFN_JetGetDatabasePages)(ULONG_PTR, ULONG, ULONG, ULONG, void *, ULONG, ULONG *, ULONG);

typedef struct {
    PFN_JetGetSystemParameterW pGetSysParam;
    PFN_JetGetTableColumnInfoW pGetColInfo;
    PFN_JetGetInstanceMiscInfo pGetInstMisc;
    PFN_JetGetVersion          pGetVer;
    PFN_JetGetSessionInfo      pGetSesInfo;
    PFN_JetGetMaxDatabaseSize  pGetMaxDb;
    PFN_JetGetDatabaseInfoW    pGetDbInfoW;
    PFN_JetGetDatabaseInfoA    pGetDbInfoA;
    PFN_JetGetTableInfoW       pGetTblInfoW;
    PFN_JetGetTableInfoA       pGetTblInfoA;
    PFN_JetGetTableIndexInfoW  pGetIdxInfoW;
    PFN_JetGetObjectInfoW      pGetObjInfoW;
    PFN_JetGetCounter          pGetCounter;
    PFN_JetGetResourceParam    pGetResParam;
    PFN_JetOSSnapshotGetFreezeInfoW pSnapInfo;
    PFN_JetGetDatabasePages    pGetDbPages;
    ULONG_PTR inst, ses, tbl, snap;
    ULONG dbid, colid;
    volatile LONG stop, bad, ok;
} ese_race_ctx;

static DWORD WINAPI ese_reader_thread(void *arg)
{
    ese_race_ctx *c = (ese_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        ULONG_PTR pval = 0;
        WCHAR wbuf[256];
        char abuf[256];
        if (c->pGetSysParam(c->inst, c->ses, 12, &pval, NULL, 0) != 0 || pval != 77) InterlockedIncrement(&c->bad);
        JET_COLDEF_ cd;
        memset(&cd, 0, sizeof cd);
        if (c->pGetColInfo(c->ses, c->tbl, L"Col1", &cd, sizeof cd, 0) != 0 || cd.columnid != c->colid) InterlockedIncrement(&c->bad);
        memset(&cd, 0, sizeof cd);
        if (c->pGetColInfo(c->ses, c->tbl, (const WCHAR *)&c->colid, &cd, sizeof cd, 6) != 0 || cd.columnid != c->colid) InterlockedIncrement(&c->bad);
        JET_COLBASEW_ cb;
        memset(&cb, 0, sizeof cb);
        if (c->pGetColInfo(c->ses, c->tbl, L"Col1", &cb, sizeof cb, 4) != 0 || cb.columnid != c->colid) InterlockedIncrement(&c->bad);
        DWORD misc[4];
        if (c->pGetInstMisc(c->inst, misc, sizeof misc, 0) != 0) InterlockedIncrement(&c->bad);
        ULONG ver = 0;
        if (c->pGetVer(c->ses, &ver) != 0 || ver == 0) InterlockedIncrement(&c->bad);
        ULONG sinfo = 99;
        if (c->pGetSesInfo(c->ses, &sinfo, sizeof sinfo, 0) != 0 || sinfo != 0) InterlockedIncrement(&c->bad);
        ULONG maxp = 0;
        if (c->pGetMaxDb(c->ses, c->dbid, &maxp, 0) != 0 || maxp != 1234) InterlockedIncrement(&c->bad);
        if (c->pGetDbInfoW(c->ses, c->dbid, wbuf, sizeof wbuf, 0) != 0 || wbuf[0] == 0) InterlockedIncrement(&c->bad);
        if (c->pGetDbInfoA(c->ses, c->dbid, abuf, sizeof abuf, 0) != 0 || abuf[0] == 0) InterlockedIncrement(&c->bad);
        if (c->pGetTblInfoW(c->ses, c->tbl, wbuf, sizeof wbuf, 1) != 0 || wcscmp(wbuf, L"Tbl1") != 0) InterlockedIncrement(&c->bad);
        if (c->pGetTblInfoA(c->ses, c->tbl, abuf, sizeof abuf, 1) != 0 || strcmp(abuf, "Tbl1") != 0) InterlockedIncrement(&c->bad);
        DWORD idxbuf[4];
        if (c->pGetIdxInfoW(c->ses, c->tbl, L"Primary", idxbuf, sizeof idxbuf, 0) != 0) InterlockedIncrement(&c->bad);
        if (c->pGetObjInfoW(c->ses, c->dbid, 1, NULL, L"Tbl1", idxbuf, sizeof idxbuf, 0) != 0) InterlockedIncrement(&c->bad);
        ULONG cnt = 99;
        if (c->pGetCounter(c->ses, 1, &cnt) != 0 || cnt != 0) InterlockedIncrement(&c->bad);
        ULONG_PTR rp = 0;
        if (c->pGetResParam(c->inst, 1, 2, &rp) != 0 || rp != 4242) InterlockedIncrement(&c->bad);
        ULONG ninst = 99; void *pinst = (void *)1;
        if (c->pSnapInfo(c->snap, &ninst, &pinst, 0) != 0 || ninst != 0 || pinst != NULL) InterlockedIncrement(&c->bad);
        BYTE pg[64]; ULONG act = 99;
        if (c->pGetDbPages(c->ses, c->dbid, 1, 1, pg, sizeof pg, &act, 0) != -1001 /* JET_errFeatureNotAvailable */)
            InterlockedIncrement(&c->bad);
        InterlockedIncrement(&c->ok);
    }
    return 0;
}

static void test_esent_rdlock_getters(void)
{
    HMODULE e = LoadLibraryA("esent.dll");
    CHECK(e != NULL, "load esent.dll");
    if (!e) return;

    PFN_JetCreateInstanceW pCreateInst = (PFN_JetCreateInstanceW)(void *)GetProcAddress(e, "JetCreateInstanceW");
    PFN_JetTerm            pTerm       = (PFN_JetTerm)(void *)GetProcAddress(e, "JetTerm");
    PFN_JetSetSystemParameterW pSetSys = (PFN_JetSetSystemParameterW)(void *)GetProcAddress(e, "JetSetSystemParameterW");
    PFN_JetInit2           pInit2      = (PFN_JetInit2)(void *)GetProcAddress(e, "JetInit2");
    PFN_JetBeginSessionW   pBegSes     = (PFN_JetBeginSessionW)(void *)GetProcAddress(e, "JetBeginSessionW");
    PFN_JetEndSession      pEndSes     = (PFN_JetEndSession)(void *)GetProcAddress(e, "JetEndSession");
    PFN_JetCreateDatabaseW pCreateDb   = (PFN_JetCreateDatabaseW)(void *)GetProcAddress(e, "JetCreateDatabaseW");
    PFN_JetCloseDatabase   pCloseDb    = (PFN_JetCloseDatabase)(void *)GetProcAddress(e, "JetCloseDatabase");
    PFN_JetCreateTableW    pCreateTbl  = (PFN_JetCreateTableW)(void *)GetProcAddress(e, "JetCreateTableW");
    PFN_JetCloseTable      pCloseTbl   = (PFN_JetCloseTable)(void *)GetProcAddress(e, "JetCloseTable");
    PFN_JetAddColumnW      pAddCol     = (PFN_JetAddColumnW)(void *)GetProcAddress(e, "JetAddColumnW");
    PFN_JetSetMaxDatabaseSize pSetMax  = (PFN_JetSetMaxDatabaseSize)(void *)GetProcAddress(e, "JetSetMaxDatabaseSize");
    PFN_JetSetResourceParam pSetRes    = (PFN_JetSetResourceParam)(void *)GetProcAddress(e, "JetSetResourceParam");
    PFN_JetOSSnapshotPrepare pSnapPrep = (PFN_JetOSSnapshotPrepare)(void *)GetProcAddress(e, "JetOSSnapshotPrepare");
    PFN_JetOSSnapshotFreezeW pSnapFrz  = (PFN_JetOSSnapshotFreezeW)(void *)GetProcAddress(e, "JetOSSnapshotFreezeW");
    PFN_JetOSSnapshotThaw    pSnapThaw = (PFN_JetOSSnapshotThaw)(void *)GetProcAddress(e, "JetOSSnapshotThaw");

    ese_race_ctx rc;
    memset(&rc, 0, sizeof rc);
    rc.pGetSysParam = (PFN_JetGetSystemParameterW)(void *)GetProcAddress(e, "JetGetSystemParameterW");
    rc.pGetColInfo  = (PFN_JetGetTableColumnInfoW)(void *)GetProcAddress(e, "JetGetTableColumnInfoW");
    rc.pGetInstMisc = (PFN_JetGetInstanceMiscInfo)(void *)GetProcAddress(e, "JetGetInstanceMiscInfo");
    rc.pGetVer      = (PFN_JetGetVersion)(void *)GetProcAddress(e, "JetGetVersion");
    rc.pGetSesInfo  = (PFN_JetGetSessionInfo)(void *)GetProcAddress(e, "JetGetSessionInfo");
    rc.pGetMaxDb    = (PFN_JetGetMaxDatabaseSize)(void *)GetProcAddress(e, "JetGetMaxDatabaseSize");
    rc.pGetDbInfoW  = (PFN_JetGetDatabaseInfoW)(void *)GetProcAddress(e, "JetGetDatabaseInfoW");
    rc.pGetDbInfoA  = (PFN_JetGetDatabaseInfoA)(void *)GetProcAddress(e, "JetGetDatabaseInfoA");
    rc.pGetTblInfoW = (PFN_JetGetTableInfoW)(void *)GetProcAddress(e, "JetGetTableInfoW");
    rc.pGetTblInfoA = (PFN_JetGetTableInfoA)(void *)GetProcAddress(e, "JetGetTableInfoA");
    rc.pGetIdxInfoW = (PFN_JetGetTableIndexInfoW)(void *)GetProcAddress(e, "JetGetTableIndexInfoW");
    rc.pGetObjInfoW = (PFN_JetGetObjectInfoW)(void *)GetProcAddress(e, "JetGetObjectInfoW");
    rc.pGetCounter  = (PFN_JetGetCounter)(void *)GetProcAddress(e, "JetGetCounter");
    rc.pGetResParam = (PFN_JetGetResourceParam)(void *)GetProcAddress(e, "JetGetResourceParam");
    rc.pSnapInfo    = (PFN_JetOSSnapshotGetFreezeInfoW)(void *)GetProcAddress(e, "JetOSSnapshotGetFreezeInfoW");
    rc.pGetDbPages  = (PFN_JetGetDatabasePages)(void *)GetProcAddress(e, "JetGetDatabasePages");

    CHECK(pCreateInst && pInit2 && pBegSes && pCreateDb && pCreateTbl && pAddCol && rc.pGetSysParam && rc.pGetColInfo && rc.pSnapInfo && rc.pGetDbPages,
          "esent exports missing");
    if (!pCreateInst || !pInit2 || !rc.pGetColInfo) return;

    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(dbpath, L"%sh55_ese_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    CHECK(pCreateInst(&rc.inst, L"H55Inst") == 0, "JetCreateInstanceW");
    CHECK(pSetSys(&rc.inst, 0, 12, 77, NULL) == 0, "JetSetSystemParameterW");
    CHECK(pSetRes(rc.inst, 1, 2, 4242) == 0, "JetSetResourceParam");
    CHECK(pInit2(&rc.inst, 0) == 0, "JetInit2");
    CHECK(pBegSes(rc.inst, &rc.ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(pCreateDb(rc.ses, dbpath, NULL, &rc.dbid, 0) == 0, "JetCreateDatabaseW");
    CHECK(pSetMax(rc.ses, rc.dbid, 1234, 0) == 0, "JetSetMaxDatabaseSize");
    CHECK(pCreateTbl(rc.ses, rc.dbid, L"Tbl1", 1, 80, &rc.tbl) == 0, "JetCreateTableW");
    JET_COLDEF_ cdef = { sizeof cdef, 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0 };
    CHECK(pAddCol(rc.ses, rc.tbl, L"Col1", &cdef, NULL, 0, &rc.colid) == 0, "JetAddColumnW");
    CHECK(pSnapPrep(&rc.snap, 0) == 0, "JetOSSnapshotPrepare");
    CHECK(pSnapFrz(rc.snap, NULL, NULL, 0) == 0, "JetOSSnapshotFreezeW");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, ese_reader_thread, &rc, 0, NULL);
    /* Also run mutating JET_ColInfoList (still ScopedWrLock) concurrently with readers */
    for (int i = 0; i < 16; i++) {
        JET_COLLIST_ cl;
        memset(&cl, 0, sizeof cl);
        CHECK(rc.pGetColInfo(rc.ses, rc.tbl, NULL, &cl, sizeof cl, 1 /* JET_ColInfoList */) == 0 && cl.cRecord >= 1,
              "JetGetTableColumnInfoW(List) i=%d", i);
        if (cl.tableid) pCloseTbl(rc.ses, cl.tableid);
    }
    InterlockedExchange(&rc.stop, 1);
    for (int i = 0; i < 4; i++) if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    CHECK(rc.bad == 0 && rc.ok > 20, "ESENT concurrent 16 JetGet* bad=%ld ok=%ld", rc.bad, rc.ok);

    pSnapThaw(rc.snap, 0);
    pCloseTbl(rc.ses, rc.tbl);
    pCloseDb(rc.ses, rc.dbid, 0);
    pEndSes(rc.ses, 0);
    pTerm(rc.inst);
    DeleteFileW(dbpath);
}

/* ---- 4. H55-PRF-07: PDH kept-FD /proc + single /proc/meminfo pass; Iphlpapi kept-FD SNMP ---- */
typedef LONG (WINAPI *PFN_PdhOpenQueryW)(const WCHAR *, DWORD_PTR, HANDLE *);
typedef LONG (WINAPI *PFN_PdhAddEnglishCounterW)(HANDLE, const WCHAR *, DWORD_PTR, HANDLE *);
typedef LONG (WINAPI *PFN_PdhCollectQueryData)(HANDLE);
typedef struct { DWORD CStatus; union { LONG longValue; double doubleValue; LONGLONG largeValue; const char *AnsiStringValue; const WCHAR *WideStringValue; }; } PDH_FMT_VAL_;
typedef LONG (WINAPI *PFN_PdhGetFormattedCounterValue)(HANDLE, DWORD, DWORD *, PDH_FMT_VAL_ *);
typedef LONG (WINAPI *PFN_PdhCloseQuery)(HANDLE);

typedef struct {
    PFN_PdhOpenQueryW pOpen;
    PFN_PdhAddEnglishCounterW pAdd;
    PFN_PdhCollectQueryData pCollect;
    PFN_PdhGetFormattedCounterValue pFmt;
    PFN_PdhCloseQuery pClose;
    volatile LONG bad;
} pdh_thr_ctx;

static DWORD WINAPI pdh_worker_thread(void *arg)
{
    pdh_thr_ctx *c = (pdh_thr_ctx *)arg;
    HANDLE q = NULL;
    if (c->pOpen(NULL, 0, &q) != 0 || !q) { InterlockedIncrement(&c->bad); return 0; }
    static const WCHAR *paths[] = {
        L"\\Processor(_Total)\\% Processor Time",
        L"\\Memory\\Available Bytes",
        L"\\Memory\\Pool Paged Bytes",
        L"\\Memory\\Pool Nonpaged Bytes",
        L"\\Memory\\Page Faults/sec",
        L"\\System\\Processor Queue Length",
        L"\\System\\System Up Time",
        L"\\System\\Context Switches/sec",
        L"\\PhysicalDisk(_Total)\\Disk Read Bytes/sec",
        L"\\Network Interface(*)\\Bytes Received/sec",
    };
    HANDLE h[10] = { 0 };
    for (int i = 0; i < 10; i++)
        if (c->pAdd(q, paths[i], 0, &h[i]) != 0) InterlockedIncrement(&c->bad);
    for (int k = 0; k < 6; k++) {
        if (c->pCollect(q) != 0) InterlockedIncrement(&c->bad);
    }
    PDH_FMT_VAL_ v;
    memset(&v, 0, sizeof v);
    if (c->pFmt(h[1], 0x00000400 /* PDH_FMT_LARGE */, NULL, &v) != 0 || v.largeValue <= 0)
        InterlockedIncrement(&c->bad);
    memset(&v, 0, sizeof v);
    if (c->pFmt(h[6], 0x00000400, NULL, &v) != 0 || v.largeValue <= 0)
        InterlockedIncrement(&c->bad);
    c->pClose(q);
    return 0;
}

typedef struct { DWORD f[23]; } IPSTATS_T_;
typedef struct { DWORD f[15]; } TCPSTATS_T_;
typedef struct { DWORD f[5]; } UDPSTATS_T_;
typedef struct { DWORD f[26]; } ICMPSTATS_T_;
typedef struct { DWORD f[516]; } ICMPSTATS_EX_T_;
typedef DWORD (WINAPI *PFN_GetIpStatsEx)(IPSTATS_T_ *, ULONG);
typedef DWORD (WINAPI *PFN_GetTcpStatsEx)(TCPSTATS_T_ *, ULONG);
typedef DWORD (WINAPI *PFN_GetUdpStatsEx)(UDPSTATS_T_ *, ULONG);
typedef DWORD (WINAPI *PFN_GetIcmpStats)(ICMPSTATS_T_ *);
typedef DWORD (WINAPI *PFN_GetIcmpStatsEx)(ICMPSTATS_EX_T_ *, ULONG);

static void test_pdh_and_iphlpapi_kept_fds(void)
{
    HMODULE pdh = LoadLibraryA("pdh.dll");
    CHECK(pdh != NULL, "load pdh.dll");
    if (pdh) {
        pdh_thr_ctx pc = {
            (PFN_PdhOpenQueryW)(void *)GetProcAddress(pdh, "PdhOpenQueryW"),
            (PFN_PdhAddEnglishCounterW)(void *)GetProcAddress(pdh, "PdhAddEnglishCounterW"),
            (PFN_PdhCollectQueryData)(void *)GetProcAddress(pdh, "PdhCollectQueryData"),
            (PFN_PdhGetFormattedCounterValue)(void *)GetProcAddress(pdh, "PdhGetFormattedCounterValue"),
            (PFN_PdhCloseQuery)(void *)GetProcAddress(pdh, "PdhCloseQuery"),
            0
        };
        CHECK(pc.pOpen && pc.pAdd && pc.pCollect && pc.pFmt && pc.pClose, "pdh exports");
        if (pc.pOpen && pc.pAdd && pc.pCollect && pc.pFmt && pc.pClose) {
            HANDLE th[3];
            for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, pdh_worker_thread, &pc, 0, NULL);
            for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], 10000); CloseHandle(th[i]); }
            CHECK(pc.bad == 0, "PDH concurrent kept-FD collect bad=%ld", pc.bad);
        }
    }

    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "load iphlpapi.dll");
    if (iph) {
        PFN_GetIpStatsEx   pIp     = (PFN_GetIpStatsEx)(void *)GetProcAddress(iph, "GetIpStatisticsEx");
        PFN_GetTcpStatsEx  pTcp    = (PFN_GetTcpStatsEx)(void *)GetProcAddress(iph, "GetTcpStatisticsEx");
        PFN_GetUdpStatsEx  pUdp    = (PFN_GetUdpStatsEx)(void *)GetProcAddress(iph, "GetUdpStatisticsEx");
        PFN_GetIcmpStats   pIcmp   = (PFN_GetIcmpStats)(void *)GetProcAddress(iph, "GetIcmpStatistics");
        PFN_GetIcmpStatsEx pIcmpEx = (PFN_GetIcmpStatsEx)(void *)GetProcAddress(iph, "GetIcmpStatisticsEx");
        CHECK(pIp && pTcp && pUdp && pIcmp && pIcmpEx, "iphlpapi stats exports");
        if (pIp && pTcp && pUdp && pIcmp && pIcmpEx) {
            for (int iter = 0; iter < 16; iter++) {
                IPSTATS_T_ ip4, ip6;
                TCPSTATS_T_ t4, t6;
                UDPSTATS_T_ u4, u6;
                ICMPSTATS_T_ ic4;
                ICMPSTATS_EX_T_ ix4, ix6;
                memset(&ip4, 0xCC, sizeof ip4); memset(&ip6, 0xCC, sizeof ip6);
                CHECK(pIp(&ip4, AF_INET) == NO_ERROR && ip4.f[1] > 0 && ip4.f[20] >= 1, "GetIpStatisticsEx(v4)");
                CHECK(pIp(&ip6, AF_INET6) == NO_ERROR && ip6.f[1] > 0 && ip6.f[20] >= 1, "GetIpStatisticsEx(v6)");
                CHECK(pTcp(&t4, AF_INET) == NO_ERROR && pTcp(&t6, AF_INET6) == NO_ERROR, "GetTcpStatisticsEx");
                CHECK(pUdp(&u4, AF_INET) == NO_ERROR && pUdp(&u6, AF_INET6) == NO_ERROR, "GetUdpStatisticsEx");
                CHECK(pIcmp(&ic4) == NO_ERROR, "GetIcmpStatistics");
                CHECK(pIcmpEx(&ix4, AF_INET) == NO_ERROR && pIcmpEx(&ix6, AF_INET6) == NO_ERROR, "GetIcmpStatisticsEx");
            }
            IPSTATS_T_ badip;
            CHECK(pIp(&badip, 999) == ERROR_INVALID_PARAMETER, "GetIpStatisticsEx bad family");
            TCPSTATS_T_ badtcp;
            CHECK(pTcp(&badtcp, 999) == ERROR_NOT_SUPPORTED, "GetTcpStatisticsEx bad family");
        }
    }
}

/* ---- 5. H55-PRF-09 (concurrent tt_hid_refresh) & H55-UNI-02 (/proc /sys dynamic reads) ---- */
static const GUID GUID_DEVINTERFACE_HID_ = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static const GUID GUID_DISPLAYCLASS_     = { 0x4D36E968, 0xE325, 0x11CE, { 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18 } };
typedef HANDLE (WINAPI *PFN_SetupDiGetClassDevsW)(const GUID *, const WCHAR *, HWND, DWORD);
typedef BOOL (WINAPI *PFN_SetupDiDestroyDeviceInfoList)(HANDLE);
typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } SP_DEV_IF_DATA_;
typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } SP_DEV_IF_DETAIL_W_;
typedef BOOL (WINAPI *PFN_SetupDiEnumDeviceInterfaces)(HANDLE, void *, const GUID *, DWORD, SP_DEV_IF_DATA_ *);
typedef BOOL (WINAPI *PFN_SetupDiGetDeviceInterfaceDetailW)(HANDLE, SP_DEV_IF_DATA_ *, SP_DEV_IF_DETAIL_W_ *, DWORD, DWORD *, void *);

static int count_hid_pid(HMODULE sa, const WCHAR *needle)
{
    PFN_SetupDiGetClassDevsW pGet = (PFN_SetupDiGetClassDevsW)(void *)GetProcAddress(sa, "SetupDiGetClassDevsW");
    PFN_SetupDiDestroyDeviceInfoList pDestroy = (PFN_SetupDiDestroyDeviceInfoList)(void *)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    PFN_SetupDiEnumDeviceInterfaces pEnum = (PFN_SetupDiEnumDeviceInterfaces)(void *)GetProcAddress(sa, "SetupDiEnumDeviceInterfaces");
    PFN_SetupDiGetDeviceInterfaceDetailW pDetail = (PFN_SetupDiGetDeviceInterfaceDetailW)(void *)GetProcAddress(sa, "SetupDiGetDeviceInterfaceDetailW");
    if (!pGet || !pDestroy || !pEnum || !pDetail) return -1;
    HANDLE h = pGet(&GUID_DEVINTERFACE_HID_, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int hits = 0;
    for (DWORD idx = 0; ; idx++) {
        SP_DEV_IF_DATA_ ifd;
        memset(&ifd, 0, sizeof ifd);
        ifd.cbSize = sizeof ifd;
        if (!pEnum(h, NULL, &GUID_DEVINTERFACE_HID_, idx, &ifd)) break;
        SP_DEV_IF_DETAIL_W_ det;
        memset(&det, 0, sizeof det);
        det.cbSize = (DWORD)(sizeof(void *) == 8 ? 8 : 6);
        if (pDetail(h, &ifd, &det, sizeof det, NULL, NULL)) {
            if (wcsstr(det.DevicePath, needle)) hits++;
        }
    }
    pDestroy(h);
    return hits;
}

static void test_hid_rebind_cached_idx(HMODULE sa)
{
    char root[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("TITANIA_H55_HID_WIN", root, sizeof root);
    if (!n || n >= sizeof root) return;
    char devnode[MAX_PATH], uev[MAX_PATH];
    snprintf(devnode, sizeof devnode, "%s\\dev\\hidraw0", root);
    snprintf(uev, sizeof uev, "%s\\sys\\devices\\h55dev0\\uevent", root);

    /* 1. Initial scan sees PID_0001 at devs[0] */
    CHECK(count_hid_pid(sa, L"pid_0001") == 1 && count_hid_pid(sa, L"pid_0002") == 0,
          "HID rebind step 1 (initial PID_0001)");

    /* 2. Unplug dev/hidraw0 -> marks devs[0] absent (wait >50 ms devenum SYNC_TTL_MS) */
    CHECK(DeleteFileA(devnode), "HID rebind delete dev/hidraw0");
    Sleep(70);
    CHECK(count_hid_pid(sa, L"pid_0001") == 0 && count_hid_pid(sa, L"pid_0002") == 0,
          "HID rebind step 2 (unplugged)");

    /* 3. Rebind same (syspath, sysname) with PID_0002 -> appends devs[1] */
    HANDLE hf = CreateFileA(uev, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "HID rebind rewrite uevent");
    if (hf != INVALID_HANDLE_VALUE) {
        const char *txt = "HID_ID=0003:00001234:00000002\nHID_NAME=H55DevB\nHID_PHYS=usb-0/input0\n";
        DWORD wr = 0;
        WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL);
        CloseHandle(hf);
    }
    hf = CreateFileA(devnode, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "HID rebind recreate dev/hidraw0");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    Sleep(70);
    CHECK(count_hid_pid(sa, L"pid_0001") == 0 && count_hid_pid(sa, L"pid_0002") == 1,
          "HID rebind step 3 (rebound PID_0002)");

    /* 4. Subsequent cached-probe refreshes MUST keep devs[1] (PID_0002) live and NOT resurrect absent devs[0] (PID_0001) */
    for (int k = 0; k < 3; k++) {
        Sleep(70);
        CHECK(count_hid_pid(sa, L"pid_0001") == 0 && count_hid_pid(sa, L"pid_0002") == 1,
              "HID rebind step 4 cached refresh k=%d", k);
    }
}

typedef struct {
    PFN_SetupDiGetClassDevsW pGet;
    PFN_SetupDiDestroyDeviceInfoList pDestroy;
    volatile LONG bad;
} hid_thr_ctx;

static DWORD WINAPI hid_enum_thread(void *arg)
{
    hid_thr_ctx *c = (hid_thr_ctx *)arg;
    for (int i = 0; i < 12; i++) {
        HANDLE h = c->pGet(&GUID_DEVINTERFACE_HID_, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
        if (h == INVALID_HANDLE_VALUE) { InterlockedIncrement(&c->bad); continue; }
        if (!c->pDestroy(h)) InterlockedIncrement(&c->bad);
    }
    return 0;
}

typedef NTSTATUS_ (WINAPI *PFN_NtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
typedef DWORD (WINAPI *PFN_PowerDeterminePlatformRoleEx)(ULONG);

static void test_hid_refresh_and_uni02(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "load setupapi.dll");
    if (sa) {
        hid_thr_ctx hc = {
            (PFN_SetupDiGetClassDevsW)(void *)GetProcAddress(sa, "SetupDiGetClassDevsW"),
            (PFN_SetupDiDestroyDeviceInfoList)(void *)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList"),
            0
        };
        CHECK(hc.pGet && hc.pDestroy, "setupapi exports");
        if (hc.pGet && hc.pDestroy) {
            HANDLE th[4];
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, hid_enum_thread, &hc, 0, NULL);
            for (int i = 0; i < 4; i++) if (th[i]) { WaitForSingleObject(th[i], 10000); CloseHandle(th[i]); }
            CHECK(hc.bad == 0, "concurrent HID refresh bad=%ld", hc.bad);

            /* Verify cached_idx direct lookup does not resurrect absent stale device on same (syspath, sysname) rebind */
            test_hid_rebind_cached_idx(sa);

            /* devenum.cpp read_sys (/sys/class/drm) */
            HANDLE disp = hc.pGet(&GUID_DISPLAYCLASS_, NULL, NULL, 0x02 /* DIGCF_PRESENT */);
            CHECK(disp != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW(DISPLAY)");
            if (disp != INVALID_HANDLE_VALUE) hc.pDestroy(disp);
        }
    }

    /* kuser.cpp: KUSER_SHARED_DATA Cookie at 0x7FFE0330 */
    DWORD cookie = *(const volatile DWORD *)(uintptr_t)0x7FFE0330u;
    CHECK(cookie != 0, "KUSER_SHARED_DATA Cookie == 0");

    /* ntdll_sysinfo.cpp: SystemBootEnvironmentInformation (90) reads /proc/sys/kernel/random/boot_id */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_NtQuerySystemInformation pQsi = nt ? (PFN_NtQuerySystemInformation)(void *)GetProcAddress(nt, "NtQuerySystemInformation") : NULL;
    CHECK(pQsi != NULL, "NtQuerySystemInformation");
    if (pQsi) {
        BYTE b[32];
        memset(b, 0, sizeof b);
        ULONG ret = 0;
        CHECK(pQsi(90, b, sizeof b, &ret) == ST_SUCCESS_ && ret == sizeof b, "SystemBootEnvironmentInformation ret=%lu", (unsigned long)ret);
        int any_nz = 0;
        for (int i = 0; i < 16; i++) if (b[i]) any_nz = 1;
        CHECK(any_nz, "boot_id GUID all zeros");
    }

    /* powrprof.cpp: PowerDeterminePlatformRoleEx reads /sys/class/power_supply */
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "load powrprof.dll");
    if (pp) {
        PFN_PowerDeterminePlatformRoleEx pRole = (PFN_PowerDeterminePlatformRoleEx)(void *)GetProcAddress(pp, "PowerDeterminePlatformRoleEx");
        CHECK(pRole != NULL, "PowerDeterminePlatformRoleEx");
        if (pRole) {
            DWORD role = pRole(2 /* POWER_PLATFORM_ROLE_V2 */);
            CHECK(role >= 1 && role <= 8, "PowerDeterminePlatformRoleEx role=%lu", (unsigned long)role);
        }
    }

    /* cpu_topo.h: GetLogicalProcessorInformationEx */
    DWORD sz = 0;
    GetLogicalProcessorInformationEx(RelationAll, NULL, &sz);
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 0, "GetLogicalProcessorInformationEx size=%lu", (unsigned long)sz);
    if (sz > 0) {
        void *buf = malloc(sz);
        CHECK(buf && GetLogicalProcessorInformationEx(RelationAll, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &sz),
              "GetLogicalProcessorInformationEx query");
        free(buf);
    }
}

int main(void)
{
    test_dsound_fx_fastmath();
    test_d3dkmt_shared_rdlock();
    test_esent_rdlock_getters();
    test_pdh_and_iphlpapi_kept_fds();
    test_hid_refresh_and_uni02();
    if (g_fail) {
        fprintf(stderr, "TEST_H55_P1_PERF_LOCKS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H55_P1_PERF_LOCKS_1440 OK\n");
    return 0;
}
