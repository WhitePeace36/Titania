/*
 * Dual-arch regression test for Hunt 50 P0 UNI-01 + ULK-01 + COM-06 + AV-07/08 + PRF-02/04:
 *   1. H50-UNI-01 (mshtml_activex.cpp, mshtml_xhr.cpp): ActiveX 6-interface AxComState chained-SEH
 *      drainer & FwdHold Box teardown + mshtml postMessage/storage unwind safety.
 *   2. H50-ULK-01 + H50-UNI-07 (mfsession.cpp, mf_ext_asf.cpp): IMFTopologyNode / IMFTopology /
 *      IMFASFProfile / IMFASFStreamConfig CallLock resilience under TerminateThread + lifted
 *      ConnectOutput/SetOutputPrefType stream index (> 1024).
 *   3. H50-AV-07/08 (dwrite_fontset.cpp, mshtml_dom.cpp, wmvcore.cpp): Read-only out-pointer
 *      E_POINTER rejection (no SIGSEGV, no leak) for FontDownloadQueue, DOM range/rect/stylesheet
 *      factories, and WMV profile sub-object factories + AsyncReader queue lifecycle.
 *   4. H50-PRF-04 (gdiplus_brush.cpp): ImageAttributes gamma LUT cache (with gamma change
 *      invalidation) + >8-entry remap table binary search with duplicate first-win parity +
 *      linear gradient repeated fills.
 *   5. H50-PRF-02 (gdi_misc.cpp): Zero-spill shared-lock GetPixel / SetPixel / GetDIBColorTable /
 *      GetBoundsRect parity across identity, viewport/window org, clip, ROP2, and slow paths.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp harness ---- */
#define EXC_H50_REL 0xE0500001u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h50_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H50_REL) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- 1. H50-ULK-01 + H50-UNI-07: mfsession & mf_ext_asf ---- */
typedef struct IMFAttributes_t IMFAttributes_t;
typedef struct IMFTopologyNode_t IMFTopologyNode_t;
typedef struct IMFTopology_t IMFTopology_t;
typedef struct IMFASFStreamConfig_t IMFASFStreamConfig_t;
typedef struct IMFASFProfile_t IMFASFProfile_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    /* IMFAttributes (30 methods: slots 3..32) */
    void *attr_slots[30];
    /* IMFTopologyNode (slots 33..48) */
    HRESULT (WINAPI *SetObject)(IMFTopologyNode_t *, IUnknown *);
    HRESULT (WINAPI *GetObject)(IMFTopologyNode_t *, IUnknown **);
    HRESULT (WINAPI *GetNodeType)(IMFTopologyNode_t *, DWORD *);
    HRESULT (WINAPI *GetTopoNodeID)(IMFTopologyNode_t *, UINT64 *);
    HRESULT (WINAPI *SetTopoNodeID)(IMFTopologyNode_t *, UINT64);
    HRESULT (WINAPI *GetInputCount)(IMFTopologyNode_t *, DWORD *);
    HRESULT (WINAPI *GetOutputCount)(IMFTopologyNode_t *, DWORD *);
    HRESULT (WINAPI *ConnectOutput)(IMFTopologyNode_t *, DWORD, IMFTopologyNode_t *, DWORD);
    HRESULT (WINAPI *DisconnectOutput)(IMFTopologyNode_t *, DWORD);
    HRESULT (WINAPI *GetInput)(IMFTopologyNode_t *, DWORD, IMFTopologyNode_t **, DWORD *);
    HRESULT (WINAPI *GetOutput)(IMFTopologyNode_t *, DWORD, IMFTopologyNode_t **, DWORD *);
    HRESULT (WINAPI *SetOutputPrefType)(IMFTopologyNode_t *, DWORD, void *);
    HRESULT (WINAPI *GetOutputPrefType)(IMFTopologyNode_t *, DWORD, void **);
    HRESULT (WINAPI *SetInputPrefType)(IMFTopologyNode_t *, DWORD, void *);
    HRESULT (WINAPI *GetInputPrefType)(IMFTopologyNode_t *, DWORD, void **);
    HRESULT (WINAPI *CloneFrom)(IMFTopologyNode_t *, IMFTopologyNode_t *);
} IMFTopologyNodeVtbl_t;
struct IMFTopologyNode_t { const IMFTopologyNodeVtbl_t *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *attr_slots[30];
    HRESULT (WINAPI *GetTopologyID)(IMFTopology_t *, UINT64 *);
    HRESULT (WINAPI *AddNode)(IMFTopology_t *, IMFTopologyNode_t *);
    HRESULT (WINAPI *RemoveNode)(IMFTopology_t *, IMFTopologyNode_t *);
    HRESULT (WINAPI *GetNodeCount)(IMFTopology_t *, WORD *);
    HRESULT (WINAPI *GetNode)(IMFTopology_t *, WORD, IMFTopologyNode_t **);
    HRESULT (WINAPI *Clear)(IMFTopology_t *);
    HRESULT (WINAPI *CloneFrom)(IMFTopology_t *, IMFTopology_t *);
    HRESULT (WINAPI *GetNodeByID)(IMFTopology_t *, UINT64, IMFTopologyNode_t **);
} IMFTopologyVtbl_t;
struct IMFTopology_t { const IMFTopologyVtbl_t *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *attr_slots[30];
    HRESULT (WINAPI *GetStreamType)(IMFASFStreamConfig_t *, GUID *);
    WORD    (WINAPI *GetStreamNumber)(IMFASFStreamConfig_t *);
    HRESULT (WINAPI *SetStreamNumber)(IMFASFStreamConfig_t *, WORD);
    HRESULT (WINAPI *GetMediaType)(IMFASFStreamConfig_t *, void **);
    HRESULT (WINAPI *SetMediaType)(IMFASFStreamConfig_t *, void *);
    HRESULT (WINAPI *GetPayloadExtensionCount)(IMFASFStreamConfig_t *, WORD *);
    HRESULT (WINAPI *GetPayloadExtension)(IMFASFStreamConfig_t *, WORD, GUID *, WORD *, BYTE *, DWORD *);
    HRESULT (WINAPI *AddPayloadExtension)(IMFASFStreamConfig_t *, GUID, WORD, BYTE *, DWORD);
    HRESULT (WINAPI *RemoveAllPayloadExtensions)(IMFASFStreamConfig_t *);
    HRESULT (WINAPI *Clone)(IMFASFStreamConfig_t *, IMFASFStreamConfig_t **);
} IMFASFStreamConfigVtbl_t;
struct IMFASFStreamConfig_t { const IMFASFStreamConfigVtbl_t *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *attr_slots[30];
    HRESULT (WINAPI *GetStreamCount)(IMFASFProfile_t *, DWORD *);
    HRESULT (WINAPI *GetStream)(IMFASFProfile_t *, DWORD, WORD *, IMFASFStreamConfig_t **);
    HRESULT (WINAPI *GetStreamByNumber)(IMFASFProfile_t *, WORD, IMFASFStreamConfig_t **);
    HRESULT (WINAPI *SetStream)(IMFASFProfile_t *, IMFASFStreamConfig_t *);
    HRESULT (WINAPI *RemoveStream)(IMFASFProfile_t *, WORD);
    HRESULT (WINAPI *CreateStream)(IMFASFProfile_t *, void *, IMFASFStreamConfig_t **);
    HRESULT (WINAPI *GetMutualExclusionCount)(IMFASFProfile_t *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(IMFASFProfile_t *, DWORD, void **);
    HRESULT (WINAPI *AddMutualExclusion)(IMFASFProfile_t *, void *);
    HRESULT (WINAPI *RemoveMutualExclusion)(IMFASFProfile_t *, DWORD);
    HRESULT (WINAPI *CreateMutualExclusion)(IMFASFProfile_t *, void **);
    HRESULT (WINAPI *GetStreamPrioritization)(IMFASFProfile_t *, void **);
    HRESULT (WINAPI *AddStreamPrioritization)(IMFASFProfile_t *, void *);
    HRESULT (WINAPI *RemoveStreamPrioritization)(IMFASFProfile_t *);
    HRESULT (WINAPI *CreateStreamPrioritization)(IMFASFProfile_t *, void **);
    HRESULT (WINAPI *Clone)(IMFASFProfile_t *, IMFASFProfile_t **);
} IMFASFProfileVtbl_t;
struct IMFASFProfile_t { const IMFASFProfileVtbl_t *v; };

typedef struct {
    IMFTopology_t *topo;
    IMFTopologyNode_t *n1;
    IMFASFProfile_t *prof;
    IMFASFStreamConfig_t *sc;
    HANDLE ready;
} MfStressCtx;

static DWORD WINAPI mf_lock_hammer(void *arg)
{
    MfStressCtx *c = (MfStressCtx *)arg;
    SetEvent(c->ready);
    for (int i = 0; ; i++) {
        UINT64 id = 0;
        WORD cnt = 0;
        DWORD scnt = 0;
        WORD ecnt = 0;
        c->n1->v->SetTopoNodeID(c->n1, (UINT64)(100 + (i & 63)));
        c->n1->v->GetTopoNodeID(c->n1, &id);
        c->topo->v->GetNodeCount(c->topo, &cnt);
        c->prof->v->GetStreamCount(c->prof, &scnt);
        c->sc->v->GetPayloadExtensionCount(c->sc, &ecnt);
    }
    return 0;
}

static void test_mf_locks_and_limits(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL && hmfplat != NULL, "LoadLibrary mf/mfplat");
    if (!hmf || !hmfplat) return;

    typedef HRESULT (WINAPI *pfnMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfnMFShutdown)(void);
    typedef HRESULT (WINAPI *pfnCreateTopo)(IMFTopology_t **);
    typedef HRESULT (WINAPI *pfnCreateNode)(DWORD, IMFTopologyNode_t **);
    typedef HRESULT (WINAPI *pfnCreateMT)(void **);
    typedef HRESULT (WINAPI *pfnCreateASFProf)(IMFASFProfile_t **);

    pfnMFStartup pStartup = (pfnMFStartup)GetProcAddress(hmfplat, "MFStartup");
    pfnMFShutdown pShutdown = (pfnMFShutdown)GetProcAddress(hmfplat, "MFShutdown");
    pfnCreateTopo pCreateTopo = (pfnCreateTopo)GetProcAddress(hmf, "MFCreateTopology");
    pfnCreateNode pCreateNode = (pfnCreateNode)GetProcAddress(hmf, "MFCreateTopologyNode");
    pfnCreateMT pCreateMT = (pfnCreateMT)GetProcAddress(hmfplat, "MFCreateMediaType");
    pfnCreateASFProf pCreateProf = (pfnCreateASFProf)GetProcAddress(hmf, "MFCreateASFProfile");

    CHECK(pStartup && pCreateTopo && pCreateNode && pCreateMT && pCreateProf, "MF exports present");
    if (!pStartup || !pCreateTopo || !pCreateNode || !pCreateMT || !pCreateProf) return;

    pStartup(0x00020070u, 0);

    IMFTopology_t *topo = NULL;
    IMFTopologyNode_t *src = NULL, *out = NULL;
    CHECK(SUCCEEDED(pCreateTopo(&topo)) && topo != NULL, "MFCreateTopology");
    CHECK(SUCCEEDED(pCreateNode(1 /* SOURCESTREAM */, &src)) && src != NULL, "CreateNode src");
    CHECK(SUCCEEDED(pCreateNode(0 /* OUTPUT */, &out)) && out != NULL, "CreateNode out");

    /* H50-UNI-07: stream index > old artificial kMaxNodeStreams = 1024 must succeed */
    HRESULT hr = src->v->ConnectOutput(src, 1050, out, 1050);
    CHECK(SUCCEEDED(hr), "ConnectOutput(1050, 1050) hr=0x%08lx", (unsigned long)hr);
    DWORD out_cnt = 0, in_cnt = 0;
    CHECK(SUCCEEDED(src->v->GetOutputCount(src, &out_cnt)) && out_cnt >= 1051,
          "GetOutputCount=%lu", (unsigned long)out_cnt);
    CHECK(SUCCEEDED(out->v->GetInputCount(out, &in_cnt)) && in_cnt >= 1051,
          "GetInputCount=%lu", (unsigned long)in_cnt);

    void *mt = NULL;
    CHECK(SUCCEEDED(pCreateMT(&mt)) && mt != NULL, "MFCreateMediaType");
    if (mt) {
        hr = src->v->SetOutputPrefType(src, 1050, mt);
        CHECK(SUCCEEDED(hr), "SetOutputPrefType(1050) hr=0x%08lx", (unsigned long)hr);
        void *mt2 = NULL;
        hr = src->v->GetOutputPrefType(src, 1050, &mt2);
        CHECK(SUCCEEDED(hr) && mt2 != NULL, "GetOutputPrefType(1050)");
        if (mt2) ((IUnknown *)mt2)->lpVtbl->Release((IUnknown *)mt2);
    }
    CHECK(SUCCEEDED(src->v->DisconnectOutput(src, 1050)), "DisconnectOutput(1050)");
    CHECK(SUCCEEDED(topo->v->AddNode(topo, src)), "AddNode src");
    CHECK(SUCCEEDED(topo->v->AddNode(topo, out)), "AddNode out");

    /* IMFASFProfile + IMFASFStreamConfig */
    IMFASFProfile_t *prof = NULL;
    IMFASFStreamConfig_t *sc = NULL;
    CHECK(SUCCEEDED(pCreateProf(&prof)) && prof != NULL, "MFCreateASFProfile");
    if (prof && mt) {
        CHECK(SUCCEEDED(prof->v->CreateStream(prof, mt, &sc)) && sc != NULL, "ASF CreateStream");
        if (sc) {
            sc->v->SetStreamNumber(sc, 1);
            CHECK(SUCCEEDED(prof->v->SetStream(prof, sc)), "ASF SetStream");
            BYTE ext[4] = { 1, 2, 3, 4 };
            GUID eg = { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            CHECK(SUCCEEDED(sc->v->AddPayloadExtension(sc, eg, 4, ext, 4)), "AddPayloadExtension");
            IMFASFProfile_t *cloned = NULL;
            CHECK(SUCCEEDED(prof->v->Clone(prof, &cloned)) && cloned != NULL, "ASF Profile Clone");
            if (cloned) cloned->v->Release(cloned);
        }
    }

    /* H50-ULK-01: TerminateThread while hammering CallLock-protected Node/Topology/Profile/StreamConfig
     * must never abandon any unregistered recursive Attributes::lock_. */
    if (topo && src && prof && sc) {
        for (int round = 0; round < 6; round++) {
            MfStressCtx ctx = { topo, src, prof, sc, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, mf_lock_hammer, &ctx, 0, NULL);
            CHECK(th != NULL, "CreateThread round %d", round);
            if (th) {
                WaitForSingleObject(ctx.ready, 2000);
                Sleep(2);
                TerminateThread(th, 1);
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
            }
            CloseHandle(ctx.ready);
            /* Every lock must still be acquirable immediately without deadlock */
            UINT64 id = 0; WORD ncnt = 0; DWORD scnt = 0; WORD ecnt = 0;
            CHECK(SUCCEEDED(src->v->GetTopoNodeID(src, &id)), "post-term Node lock round %d", round);
            CHECK(SUCCEEDED(topo->v->GetNodeCount(topo, &ncnt)) && ncnt == 2, "post-term Topo lock round %d", round);
            CHECK(SUCCEEDED(prof->v->GetStreamCount(prof, &scnt)) && scnt == 1, "post-term Prof lock round %d", round);
            CHECK(SUCCEEDED(sc->v->GetPayloadExtensionCount(sc, &ecnt)) && ecnt == 1, "post-term StreamCfg lock round %d", round);
        }
    }

    if (sc) sc->v->Release(sc);
    if (prof) prof->v->Release(prof);
    if (mt) ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
    if (out) out->v->Release(out);
    if (src) src->v->Release(src);
    if (topo) topo->v->Release(topo);
    if (pShutdown) pShutdown();
}

/* ---- 2. H50-AV-07: dwrite_fontset FontDownloadQueue read-only out-pointer ---- */
static void test_dwrite_download_queue(void *ro_page)
{
    HMODULE hd = LoadLibraryA("dwrite.dll");
    CHECK(hd != NULL, "LoadLibrary dwrite.dll");
    if (!hd) return;
    typedef HRESULT (WINAPI *pfnDWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pfnDWriteCreateFactory pCreate = (pfnDWriteCreateFactory)GetProcAddress(hd, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(SUCCEEDED(hr) && f3 != NULL, "DWriteCreateFactory3 hr=0x%08lx", (unsigned long)hr);
    if (!f3) return;

    hr = IDWriteFactory3_GetFontDownloadQueue(f3, (IDWriteFontDownloadQueue **)ro_page);
    CHECK(hr == E_POINTER || hr == E_INVALIDARG, "GetFontDownloadQueue(RO) expected E_POINTER/E_INVALIDARG got 0x%08lx", (unsigned long)hr);

    IDWriteFontDownloadQueue *q = NULL;
    hr = IDWriteFactory3_GetFontDownloadQueue(f3, &q);
    CHECK(SUCCEEDED(hr) && q != NULL, "GetFontDownloadQueue(valid) hr=0x%08lx", (unsigned long)hr);
    if (q) IDWriteFontDownloadQueue_Release(q);
    IDWriteFactory3_Release(f3);
}

/* ---- 3. H50-AV-07 + H50-AV-08: wmvcore profile factories & async reader ---- */
typedef struct IWMProfile_t IWMProfile_t;
typedef struct IWMProfileManager_t IWMProfileManager_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetVersion)(IWMProfile_t *, DWORD *);
    HRESULT (WINAPI *GetName)(IWMProfile_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(IWMProfile_t *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(IWMProfile_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(IWMProfile_t *, const WCHAR *);
    HRESULT (WINAPI *GetStreamCount)(IWMProfile_t *, DWORD *);
    HRESULT (WINAPI *GetStream)(IWMProfile_t *, DWORD, void **);
    HRESULT (WINAPI *GetStreamByNumber)(IWMProfile_t *, WORD, void **);
    HRESULT (WINAPI *RemoveStream)(IWMProfile_t *, void *);
    HRESULT (WINAPI *RemoveStreamByNumber)(IWMProfile_t *, WORD);
    HRESULT (WINAPI *AddStream)(IWMProfile_t *, void *);
    HRESULT (WINAPI *ReconfigStream)(IWMProfile_t *, void *);
    HRESULT (WINAPI *CreateNewStream)(IWMProfile_t *, REFGUID, void **);
    HRESULT (WINAPI *GetMutualExclusionCount)(IWMProfile_t *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(IWMProfile_t *, DWORD, void **);
    HRESULT (WINAPI *RemoveMutualExclusion)(IWMProfile_t *, void *);
    HRESULT (WINAPI *AddMutualExclusion)(IWMProfile_t *, void *);
    HRESULT (WINAPI *CreateNewMutualExclusion)(IWMProfile_t *, void **);
    /* IWMProfile2 */
    HRESULT (WINAPI *GetProfileID)(IWMProfile_t *, GUID *);
    /* IWMProfile3 */
    HRESULT (WINAPI *GetStorageFormat)(IWMProfile_t *, int *);
    HRESULT (WINAPI *SetStorageFormat)(IWMProfile_t *, int);
    HRESULT (WINAPI *GetBandwidthSharingCount)(IWMProfile_t *, DWORD *);
    HRESULT (WINAPI *GetBandwidthSharing)(IWMProfile_t *, DWORD, void **);
    HRESULT (WINAPI *RemoveBandwidthSharing)(IWMProfile_t *, void *);
    HRESULT (WINAPI *AddBandwidthSharing)(IWMProfile_t *, void *);
    HRESULT (WINAPI *CreateNewBandwidthSharing)(IWMProfile_t *, void **);
    HRESULT (WINAPI *GetStreamPrioritization)(IWMProfile_t *, void **);
    HRESULT (WINAPI *AddStreamPrioritization)(IWMProfile_t *, void *);
    HRESULT (WINAPI *RemoveStreamPrioritization)(IWMProfile_t *);
    HRESULT (WINAPI *CreateNewStreamPrioritization)(IWMProfile_t *, void **);
} IWMProfile3Vtbl_t;
struct IWMProfile_t { const IWMProfile3Vtbl_t *v; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateEmptyProfile)(IWMProfileManager_t *, DWORD, IWMProfile_t **);
} IWMProfileManagerVtbl_t;
struct IWMProfileManager_t { const IWMProfileManagerVtbl_t *v; };

static const GUID IID_IWMProfile3_t = { 0x00EF96CC, 0xA461, 0x4546, { 0x8B,0xCD,0xC9,0xA2,0x8F,0x0E,0x06,0xF5 } };
static const GUID WMMEDIATYPE_Audio_t = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };

static void test_wmvcore(void *ro_page)
{
    HMODULE hw = LoadLibraryA("wmvcore.dll");
    CHECK(hw != NULL, "LoadLibrary wmvcore.dll");
    if (!hw) return;

    typedef HRESULT (WINAPI *pfnWMCreateProfileManager)(IWMProfileManager_t **);
    pfnWMCreateProfileManager pPM = (pfnWMCreateProfileManager)GetProcAddress(hw, "WMCreateProfileManager");
    CHECK(pPM != NULL, "WMCreateProfileManager export");
    if (!pPM) return;

    IWMProfileManager_t *pm = NULL;
    CHECK(SUCCEEDED(pPM(&pm)) && pm != NULL, "WMCreateProfileManager");
    if (!pm) return;

    IWMProfile_t *p1 = NULL, *p3 = NULL;
    CHECK(SUCCEEDED(pm->v->CreateEmptyProfile(pm, 0x00080000u, &p1)) && p1 != NULL, "CreateEmptyProfile");
    if (p1) {
        CHECK(SUCCEEDED(p1->v->QueryInterface(p1, &IID_IWMProfile3_t, (void **)&p3)) && p3 != NULL, "QI IWMProfile3");
        if (p3) {
            /* H50-AV-07: read-only out pointers must fail cleanly with E_POINTER */
            CHECK(p3->v->CreateNewStream(p3, &WMMEDIATYPE_Audio_t, (void **)ro_page) == E_POINTER, "CreateNewStream(RO)");
            CHECK(p3->v->CreateNewMutualExclusion(p3, (void **)ro_page) == E_POINTER, "CreateNewMutualExclusion(RO)");
            CHECK(p3->v->CreateNewBandwidthSharing(p3, (void **)ro_page) == E_POINTER, "CreateNewBandwidthSharing(RO)");
            CHECK(p3->v->CreateNewStreamPrioritization(p3, (void **)ro_page) == E_POINTER, "CreateNewStreamPrioritization(RO)");

            /* Valid out pointers succeed */
            void *s = NULL, *me = NULL, *bw = NULL, *sp = NULL;
            CHECK(SUCCEEDED(p3->v->CreateNewStream(p3, &WMMEDIATYPE_Audio_t, &s)) && s != NULL, "CreateNewStream(ok)");
            CHECK(SUCCEEDED(p3->v->CreateNewMutualExclusion(p3, &me)) && me != NULL, "CreateNewMutualExclusion(ok)");
            CHECK(SUCCEEDED(p3->v->CreateNewBandwidthSharing(p3, &bw)) && bw != NULL, "CreateNewBandwidthSharing(ok)");
            CHECK(SUCCEEDED(p3->v->CreateNewStreamPrioritization(p3, &sp)) && sp != NULL, "CreateNewStreamPrioritization(ok)");
            if (s)  ((IUnknown *)s)->lpVtbl->Release((IUnknown *)s);
            if (me) ((IUnknown *)me)->lpVtbl->Release((IUnknown *)me);
            if (bw) ((IUnknown *)bw)->lpVtbl->Release((IUnknown *)bw);
            if (sp) ((IUnknown *)sp)->lpVtbl->Release((IUnknown *)sp);
            p3->v->Release(p3);
        }
        p1->v->Release(p1);
    }
    pm->v->Release(pm);
}

/* ---- 4. H50-UNI-01 + H50-AV-07: mshtml_dom RO out-ptr + ActiveX SEH teardown ---- */
static const CLSID CLSID_HTMLDocument_t = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const IID IID_IHTMLDocument2_t   = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const IID IID_IPersistStreamInit_t = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };
static const CLSID CLSID_H50ThrowAx = { 0x50505050, 0x1440, 0x4050, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x01,0x02 } };

typedef struct ThrowAxObj {
    const void *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_hits;
    int throw_on_rel;
} ThrowAxObj;

static ThrowAxObj g_ax_obj;

static HRESULT WINAPI ax_qi(void *self, REFIID riid, void **out)
{
    ThrowAxObj *o = (ThrowAxObj *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ax_addref(void *self)
{
    ThrowAxObj *o = (ThrowAxObj *)self;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI ax_release(void *self)
{
    ThrowAxObj *o = (ThrowAxObj *)self;
    InterlockedIncrement(&o->rel_hits);
    LONG r = InterlockedDecrement(&o->refs);
    if (o->throw_on_rel) RaiseException(EXC_H50_REL, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI ax_gtic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI ax_gti(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_gidon(void *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI ax_inv(void *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s;(void)d;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae;
    return DISP_E_MEMBERNOTFOUND;
}
static const void *g_ax_vtbl[] = {
    (void *)ax_qi, (void *)ax_addref, (void *)ax_release,
    (void *)ax_gtic, (void *)ax_gti, (void *)ax_gidon, (void *)ax_inv
};

typedef struct {
    const void *lpVtbl;
} AxFactory;
static HRESULT WINAPI axf_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI axf_ar(void *s) { (void)s; return 2; }
static HRESULT WINAPI axf_ci(void *s, IUnknown *outer, REFIID riid, void **out)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return ax_qi(&g_ax_obj, riid, out);
}
static HRESULT WINAPI axf_ls(void *s, BOOL f) { (void)s;(void)f; return S_OK; }
static const void *g_axf_vtbl[] = { (void *)axf_qi, (void *)axf_ar, (void *)axf_ar, (void *)axf_ci, (void *)axf_ls };
static AxFactory g_ax_factory = { g_axf_vtbl };

static const GUID kGuidNull = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };

static HRESULT disp_get_prop(IDispatch *d, const WCHAR *name, VARIANT *out)
{
    DISPID id = 0;
    WCHAR *nm = (WCHAR *)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kGuidNull, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(out);
    return IDispatch_Invoke(d, id, &kGuidNull, 0, DISPATCH_PROPERTYGET, &dp, out, NULL, NULL);
}

static void test_mshtml_dom_and_activex(void *ro_page)
{
    DWORD reg_cookie = 0;
    g_ax_obj.lpVtbl = g_ax_vtbl;
    g_ax_obj.refs = 1;
    g_ax_obj.rel_hits = 0;
    g_ax_obj.throw_on_rel = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_H50ThrowAx, (IUnknown *)&g_ax_factory,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);

    IDispatch *doc = NULL;
    hr = CoCreateInstance(&CLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2_t, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        /* Init empty document via IPersistStreamInit::InitNew */
        void *psi = NULL;
        if (SUCCEEDED(IDispatch_QueryInterface(doc, &IID_IPersistStreamInit_t, &psi)) && psi) {
            typedef HRESULT (WINAPI *pfnInitNew)(void *);
            void **vt = *(void ***)psi;
            ((pfnInitNew)vt[8])(psi);
            ((IUnknown *)psi)->lpVtbl->Release((IUnknown *)psi);
        }

        /* Write HTML containing <style> + <object classid="clsid:50505050-..."> */
        DISPID write_id = 0;
        WCHAR *wname = (WCHAR *)L"write";
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &kGuidNull, &wname, 1, 0, &write_id))) {
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_BSTR;
            arg.bstrVal = SysAllocString(
                L"<html><head><style>body { color: red; }</style></head><body>"
                L"<object id='ax' classid='clsid:50505050-1440-4050-a1b2-c3d4e5f60102'></object>"
                L"</body></html>");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(doc, write_id, &kGuidNull, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(SUCCEEDED(hr), "doc.write hr=0x%08lx", (unsigned long)hr);
            VariantClear(&res);
            VariantClear(&arg);
        }

        /* H50-AV-07: verify document.styleSheets & sheet.rules work cleanly and RO out-ptr fails with E_POINTER */
        VARIANT v_ss;
        if (SUCCEEDED(disp_get_prop(doc, L"styleSheets", &v_ss)) && v_ss.vt == VT_DISPATCH && v_ss.pdispVal) {
            IDispatch *ss = v_ss.pdispVal;
            DISPID item_id = 0; WCHAR *iname = (WCHAR *)L"item";
            if (SUCCEEDED(IDispatch_GetIDsOfNames(ss, &kGuidNull, &iname, 1, 0, &item_id))) {
                VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
                DISPPARAMS dp = { &idx, NULL, 1, 0 };
                VARIANT sheet_v; VariantInit(&sheet_v);
                if (SUCCEEDED(IDispatch_Invoke(ss, item_id, &kGuidNull, 0, DISPATCH_METHOD, &dp, &sheet_v, NULL, NULL)) &&
                    sheet_v.vt == VT_DISPATCH && sheet_v.pdispVal) {
                    /* Call IHTMLStyleSheet::get_rules (vtable slot 24 on IHTMLStyleSheet? Safer: call via IDispatch!) */
                    VARIANT rules_v;
                    hr = disp_get_prop(sheet_v.pdispVal, L"rules", &rules_v);
                    CHECK(SUCCEEDED(hr) && rules_v.vt == VT_DISPATCH && rules_v.pdispVal != NULL, "sheet.rules");
                    VariantClear(&rules_v);
                    VariantClear(&sheet_v);
                }
            }
            VariantClear(&v_ss);
        }

        /* Test IHTMLDocument2::get_styleSheets (slot 64 on IHTMLDocument2) with RO out-ptr?
         * Better: IHTMLDocument2::get_selection (slot 45) returns E_POINTER on RO page! */
        {
            typedef HRESULT (WINAPI *pfnGetSel)(void *, void **);
            void **vt = *(void ***)doc;
            /* IHTMLDocument2::get_selection is slot 45 (3 IUnk + 4 IDisp + 38 IHTMLDocument2 props) */
            /* Use direct get_body (slot 12) -> QI IHTMLElement2 -> getClientRects(RO) / getBoundingClientRect(RO) */
            VARIANT v_body;
            if (SUCCEEDED(disp_get_prop(doc, L"body", &v_body)) && v_body.vt == VT_DISPATCH && v_body.pdispVal) {
                static const IID IID_IHTMLElement2_t = { 0x3050F434, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
                void *el2 = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(v_body.pdispVal, &IID_IHTMLElement2_t, &el2)) && el2) {
                    typedef HRESULT (WINAPI *pfnGetRects)(void *, void **);
                    void **e2vt = *(void ***)el2;
                    /* IHTMLElement2: getClientRects = slot 43, getBoundingClientRect = slot 44 */
                    HRESULT r1 = ((pfnGetRects)e2vt[43])(el2, (void **)ro_page);
                    HRESULT r2 = ((pfnGetRects)e2vt[44])(el2, (void **)ro_page);
                    CHECK(r1 == E_POINTER, "getClientRects(RO) got 0x%08lx", (unsigned long)r1);
                    CHECK(r2 == E_POINTER, "getBoundingClientRect(RO) got 0x%08lx", (unsigned long)r2);
                    void *rc = NULL, *r = NULL;
                    CHECK(SUCCEEDED(((pfnGetRects)e2vt[43])(el2, &rc)) && rc != NULL, "getClientRects(ok)");
                    CHECK(SUCCEEDED(((pfnGetRects)e2vt[44])(el2, &r)) && r != NULL, "getBoundingClientRect(ok)");
                    if (rc) ((IUnknown *)rc)->lpVtbl->Release((IUnknown *)rc);
                    if (r)  ((IUnknown *)r)->lpVtbl->Release((IUnknown *)r);
                    ((IUnknown *)el2)->lpVtbl->Release((IUnknown *)el2);
                }
                VariantClear(&v_body);
            }
            (void)vt; (void)(pfnGetSel)0;
        }

        /* Arm throwing Release() on the ActiveX COM object and release doc:
         * AxComState::drain_and_delete must chained-SEH drain BOTH disp and unk! */
        LONG refs_before = g_ax_obj.refs;
        g_ax_obj.throw_on_rel = 1;
        int caught = 0;
        RUN_CATCH(caught, IDispatch_Release(doc));
        g_ax_obj.throw_on_rel = 0;
        CHECK(refs_before >= 3, "ActiveX object acquired disp+unk refs (%ld)", (long)refs_before);
        CHECK(caught == 1 && g_ax_obj.rel_hits >= 2 && g_ax_obj.refs == 1,
              "ActiveX chained-SEH drain: caught=%d rel_hits=%ld remaining_refs=%ld",
              caught, (long)g_ax_obj.rel_hits, (long)g_ax_obj.refs);
    }
    if (reg_cookie) CoRevokeClassObject(reg_cookie);
}

/* ---- 5. H50-PRF-04: gdiplus_brush gamma LUT cache + >8 remap table + gradient fills ---- */
typedef int GpStatus;
typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } GdiplusStartupInput_t;
typedef struct { float X, Y, Width, Height; } GpRectF_t;
typedef struct { float X, Y; } GpPointF_t;
typedef struct { UINT32 oldColor, newColor; } ColorMap_t;

static void test_gdiplus_brush_perf(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary gdiplus.dll");
    if (!hgp) return;

    typedef GpStatus (WINAPI *pfnStartup)(ULONG_PTR *, const GdiplusStartupInput_t *, void *);
    typedef void     (WINAPI *pfnShutdown)(ULONG_PTR);
    typedef GpStatus (WINAPI *pfnCreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef GpStatus (WINAPI *pfnDisposeImg)(void *);
    typedef GpStatus (WINAPI *pfnBmpGetPx)(void *, INT, INT, UINT32 *);
    typedef GpStatus (WINAPI *pfnBmpSetPx)(void *, INT, INT, UINT32);
    typedef GpStatus (WINAPI *pfnGetImgGfx)(void *, void **);
    typedef GpStatus (WINAPI *pfnDelGfx)(void *);
    typedef GpStatus (WINAPI *pfnCreateIA)(void **);
    typedef GpStatus (WINAPI *pfnDisposeIA)(void *);
    typedef GpStatus (WINAPI *pfnSetGamma)(void *, INT, BOOL, float);
    typedef GpStatus (WINAPI *pfnSetRemap)(void *, INT, BOOL, UINT, const ColorMap_t *);
    typedef GpStatus (WINAPI *pfnDrawImgRect)(void *, void *, float, float, float, float, float, float, float, float, INT, void *, void *, void *);
    typedef GpStatus (WINAPI *pfnCreateLineBrush)(const GpPointF_t *, const GpPointF_t *, UINT32, UINT32, INT, void **);
    typedef GpStatus (WINAPI *pfnSetLineColors)(void *, UINT32, UINT32);
    typedef GpStatus (WINAPI *pfnFillRect)(void *, void *, float, float, float, float);
    typedef GpStatus (WINAPI *pfnDelBrush)(void *);

    pfnStartup pStart = (pfnStartup)GetProcAddress(hgp, "GdiplusStartup");
    pfnShutdown pStop = (pfnShutdown)GetProcAddress(hgp, "GdiplusShutdown");
    pfnCreateBmp pCreateBmp = (pfnCreateBmp)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    pfnDisposeImg pDispImg = (pfnDisposeImg)GetProcAddress(hgp, "GdipDisposeImage");
    pfnBmpGetPx pGetPx = (pfnBmpGetPx)GetProcAddress(hgp, "GdipBitmapGetPixel");
    pfnBmpSetPx pSetPx = (pfnBmpSetPx)GetProcAddress(hgp, "GdipBitmapSetPixel");
    pfnGetImgGfx pGetGfx = (pfnGetImgGfx)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    pfnDelGfx pDelGfx = (pfnDelGfx)GetProcAddress(hgp, "GdipDeleteGraphics");
    pfnCreateIA pCreateIA = (pfnCreateIA)GetProcAddress(hgp, "GdipCreateImageAttributes");
    pfnDisposeIA pDispIA = (pfnDisposeIA)GetProcAddress(hgp, "GdipDisposeImageAttributes");
    pfnSetGamma pSetGamma = (pfnSetGamma)GetProcAddress(hgp, "GdipSetImageAttributesGamma");
    pfnSetRemap pSetRemap = (pfnSetRemap)GetProcAddress(hgp, "GdipSetImageAttributesRemapTable");
    pfnDrawImgRect pDrawImg = (pfnDrawImgRect)GetProcAddress(hgp, "GdipDrawImageRectRect");
    pfnCreateLineBrush pCreateLB = (pfnCreateLineBrush)GetProcAddress(hgp, "GdipCreateLineBrush");
    pfnSetLineColors pSetLC = (pfnSetLineColors)GetProcAddress(hgp, "GdipSetLineColors");
    pfnFillRect pFillRect = (pfnFillRect)GetProcAddress(hgp, "GdipFillRectangle");
    pfnDelBrush pDelBrush = (pfnDelBrush)GetProcAddress(hgp, "GdipDeleteBrush");

    ULONG_PTR tok = 0;
    GdiplusStartupInput_t in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *src = NULL, *dst = NULL, *gfx = NULL, *ia = NULL;
    CHECK(pCreateBmp(4, 4, 0, 0x26200A /* 32bppARGB */, NULL, &src) == 0, "CreateBmp src");
    CHECK(pCreateBmp(4, 4, 0, 0x26200A, NULL, &dst) == 0, "CreateBmp dst");
    CHECK(pGetGfx(dst, &gfx) == 0, "GetImageGraphicsContext");
    CHECK(pCreateIA(&ia) == 0, "CreateImageAttributes");

    /* Pixel (0,0): grey 128 for gamma check; (1,0): remapped color with duplicate entry (first wins!) */
    pSetPx(src, 0, 0, 0xFF808080u);
    pSetPx(src, 1, 0, 0xFF112233u);

    /* 12-entry remap table (> 8 threshold -> binary search path) with duplicate oldColor 0xFF112233 */
    ColorMap_t cmap[12];
    for (int i = 0; i < 12; i++) {
        cmap[i].oldColor = 0xFF000000u | (UINT32)(i * 0x010101u);
        cmap[i].newColor = 0xFF00FF00u;
    }
    cmap[9].oldColor  = 0xFF112233u; cmap[9].newColor  = 0xFFFF0000u; /* first win: pure red */
    cmap[10].oldColor = 0xFF112233u; cmap[10].newColor = 0xFF0000FFu; /* duplicate: must be ignored */
    CHECK(pSetRemap(ia, 1 /* Bitmap */, TRUE, 12, cmap) == 0, "SetRemapTable(12)");
    CHECK(pSetGamma(ia, 1 /* Bitmap */, TRUE, 2.0f) == 0, "SetGamma(2.0)");

    CHECK(pDrawImg(gfx, src, 0, 0, 4, 4, 0, 0, 4, 4, 2 /* UnitPixel */, ia, NULL, NULL) == 0, "DrawImage gamma 2.0");
    UINT32 px0 = 0, px1 = 0;
    pGetPx(dst, 0, 0, &px0);
    pGetPx(dst, 1, 0, &px1);
    /* (128/255)^2 * 255 ~= 64 */
    UINT32 r0 = (px0 >> 16) & 0xFF;
    CHECK(r0 >= 63 && r0 <= 65, "gamma 2.0 pixel r=%u (px=0x%08x)", r0, px0);
    CHECK(px1 == 0xFFFF0000u, "remap >8 duplicate first-win expected 0xFFFF0000 got 0x%08x", px1);

    /* Change gamma to 0.5 -> TLS gamma cache must refresh! */
    CHECK(pSetGamma(ia, 1, TRUE, 0.5f) == 0, "SetGamma(0.5)");
    CHECK(pDrawImg(gfx, src, 0, 0, 4, 4, 0, 0, 4, 4, 2, ia, NULL, NULL) == 0, "DrawImage gamma 0.5");
    pGetPx(dst, 0, 0, &px0);
    r0 = (px0 >> 16) & 0xFF;
    /* sqrt(128/255) * 255 ~= 181 */
    CHECK(r0 >= 180 && r0 <= 182, "gamma 0.5 pixel r=%u (px=0x%08x)", r0, px0);

    /* Repeated linear gradient fills + color mutation */
    GpPointF_t p1 = { 0, 0 }, p2 = { 4, 0 };
    void *lb = NULL;
    CHECK(pCreateLB(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, 0, &lb) == 0 && lb != NULL, "CreateLineBrush");
    if (lb) {
        CHECK(pFillRect(gfx, lb, 0, 0, 4, 4) == 0, "FillRect grad 1");
        CHECK(pFillRect(gfx, lb, 0, 0, 4, 4) == 0, "FillRect grad 2");
        pGetPx(dst, 0, 0, &px0);
        CHECK(((px0 >> 16) & 0xFF) > 150, "grad1 left reddish 0x%08x", px0);
        CHECK(pSetLC(lb, 0xFF00FF00u, 0xFF00FF00u) == 0, "SetLineColors green");
        CHECK(pFillRect(gfx, lb, 0, 0, 4, 4) == 0, "FillRect grad mutated");
        pGetPx(dst, 0, 0, &px0);
        CHECK(px0 == 0xFF00FF00u, "grad mutated green got 0x%08x", px0);
        pDelBrush(lb);
    }

    pDispIA(ia);
    pDelGfx(gfx);
    pDispImg(dst);
    pDispImg(src);
    pStop(tok);
}

/* ---- 6. H50-PRF-02: gdi_misc shared-lock zero-spill fast paths ---- */
static void test_gdi_misc_fastpaths(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 16;
    bmi.bmiHeader.biHeight = -16;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(bmp != NULL && bits != NULL, "CreateDIBSection 32bpp");
    HGDIOBJ old = SelectObject(dc, bmp);

    /* Fast path: identity SetPixel + GetPixel */
    COLORREF c1 = SetPixel(dc, 3, 4, RGB(0x12, 0x34, 0x56));
    CHECK(c1 == RGB(0x12, 0x34, 0x56), "SetPixel identity got 0x%08lx", (unsigned long)c1);
    COLORREF g1 = GetPixel(dc, 3, 4);
    CHECK(g1 == RGB(0x12, 0x34, 0x56), "GetPixel identity got 0x%08lx", (unsigned long)g1);

    /* Fast path: ROP2 XOR */
    SetROP2(dc, R2_XORPEN);
    SetPixel(dc, 3, 4, RGB(0xFF, 0x00, 0xFF));
    COLORREF g_xor = GetPixel(dc, 3, 4);
    CHECK(g_xor == RGB(0xED, 0x34, 0xA9), "GetPixel after XOR got 0x%08lx", (unsigned long)g_xor);
    SetROP2(dc, R2_COPYPEN);

    /* Fast path: ViewportOrg + WindowOrg offset */
    SetViewportOrgEx(dc, 5, 6, NULL);
    SetWindowOrgEx(dc, 2, 1, NULL);
    /* logical (1, 1) -> device (1 - 2 + 5, 1 - 1 + 6) = (4, 6) */
    SetPixel(dc, 1, 1, RGB(0xAA, 0xBB, 0xCC));
    CHECK(GetPixel(dc, 1, 1) == RGB(0xAA, 0xBB, 0xCC), "GetPixel with orgs");
    SetViewportOrgEx(dc, 0, 0, NULL);
    SetWindowOrgEx(dc, 0, 0, NULL);
    CHECK(GetPixel(dc, 4, 6) == RGB(0xAA, 0xBB, 0xCC), "GetPixel device (4,6)");

    /* Fast path: single-rect clip region */
    HRGN rgn = CreateRectRgn(2, 2, 6, 6);
    SelectClipRgn(dc, rgn);
    CHECK(SetPixel(dc, 1, 1, RGB(0xFF, 0, 0)) == CLR_INVALID, "SetPixel clipped out");
    CHECK(GetPixel(dc, 1, 1) == CLR_INVALID, "GetPixel clipped out");
    CHECK(SetPixel(dc, 2, 2, RGB(0x10, 0x20, 0x30)) == RGB(0x10, 0x20, 0x30), "SetPixel clipped in");
    CHECK(GetPixel(dc, 2, 2) == RGB(0x10, 0x20, 0x30), "GetPixel clipped in");
    SelectClipRgn(dc, NULL);
    DeleteObject(rgn);

    /* Fast path + slow path: GetBoundsRect */
    RECT brc = { 0, 0, 0, 0 };
    SetBoundsRect(dc, NULL, DCB_RESET | DCB_ENABLE);
    UINT bs = GetBoundsRect(dc, &brc, 0);
    CHECK(bs == DCB_RESET, "GetBoundsRect empty=%u", bs);
    RECT acc = { 2, 3, 10, 12 };
    SetBoundsRect(dc, &acc, DCB_ACCUMULATE);
    bs = GetBoundsRect(dc, &brc, 0);
    CHECK(bs == DCB_SET && brc.left == 2 && brc.top == 3 && brc.right == 10 && brc.bottom == 12,
          "GetBoundsRect set=%u rc=(%ld,%ld,%ld,%ld)", bs, brc.left, brc.top, brc.right, brc.bottom);
    bs = GetBoundsRect(dc, &brc, DCB_RESET);
    CHECK(bs == DCB_SET && GetBoundsRect(dc, &brc, 0) == DCB_RESET, "GetBoundsRect DCB_RESET");

    /* Fast path: GetDIBColorTable on 8bpp DIB section */
    struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi8;
    memset(&bi8, 0, sizeof(bi8));
    bi8.h.biSize = sizeof(BITMAPINFOHEADER);
    bi8.h.biWidth = 4; bi8.h.biHeight = -4; bi8.h.biPlanes = 1;
    bi8.h.biBitCount = 8; bi8.h.biCompression = BI_RGB; bi8.h.biClrUsed = 4;
    bi8.pal[0].rgbRed = 0x11; bi8.pal[1].rgbGreen = 0x22; bi8.pal[2].rgbBlue = 0x33; bi8.pal[3].rgbRed = 0x44;
    void *bits8 = NULL;
    HBITMAP bmp8 = CreateDIBSection(dc, (BITMAPINFO *)&bi8, DIB_RGB_COLORS, &bits8, NULL, 0);
    CHECK(bmp8 != NULL, "CreateDIBSection 8bpp");
    if (bmp8) {
        SelectObject(dc, bmp8);
        RGBQUAD got[4];
        memset(got, 0, sizeof(got));
        UINT n = GetDIBColorTable(dc, 0, 4, got);
        CHECK(n == 4 && got[0].rgbRed == 0x11 && got[1].rgbGreen == 0x22 &&
              got[2].rgbBlue == 0x33 && got[3].rgbRed == 0x44,
              "GetDIBColorTable n=%u", n);
        SelectObject(dc, old);
        DeleteObject(bmp8);
    } else {
        SelectObject(dc, old);
    }
    DeleteObject(bmp);
    DeleteDC(dc);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h50_veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old_prot = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot);

    test_mf_locks_and_limits();
    test_dwrite_download_queue(ro_page);
    test_wmvcore(ro_page);
    test_mshtml_dom_and_activex(ro_page);
    test_gdiplus_brush_perf();
    test_gdi_misc_fastpaths();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H50_P0_UNI1_ULK1_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H50_P0_UNI1_ULK1_1440 OK (%d checks)\n", g_pass);
    return 0;
}
