/*
 * Dual-arch regression test for H84-AV-12 Wave 47 (final 3 COM TUs repo-wide) + H87-PRF-06:
 *   1. dxcore.dll      (src/dxcore.cpp)
 *   2. hrtfapo.dll     (src/xaudio2_hrtf.cpp)
 *   3. amd_ags_x64/x86 (src/amd_ags.cpp)
 *
 * Exercises fault-safe QueryInterface / com_clear / com_publish* / com_poke_u32_ms,
 * single-snapshot guest reads, split-page boundary faults, multi-out non-clobber &
 * rollback, refcount preservation on write fault, and x64 XMM6-15 callee-save parity.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <ks.h>
#include <ksmedia.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static BYTE *g_na_page;
static BYTE *g_ro_page;
static BYTE *g_split_rw; /* 2 pages: [0..4095] RW, [4096..8191] NA */
static BYTE *g_split_ro; /* 2 pages: [0..4095] RO, [4096..8191] NA */

static void init_guard_pages(void)
{
    DWORD oldp = 0;
    g_na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_split_rw = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_split_ro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_na_page && g_ro_page && g_split_rw && g_split_ro, "VirtualAlloc guard pages");
    if (g_ro_page) {
        memset(g_ro_page, 0xA5, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }
    if (g_split_rw)
        VirtualProtect(g_split_rw + 4096, 4096, PAGE_NOACCESS, &oldp);
    if (g_split_ro) {
        memset(g_split_ro, 0x5A, 4096);
        VirtualProtect(g_split_ro, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(g_split_ro + 4096, 4096, PAGE_NOACCESS, &oldp);
    }
}

/* ---- 1. DXCore ---- */
DEFINE_GUID(IID_IDXCoreAdapterFactory_, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
DEFINE_GUID(IID_IDXCoreAdapterList_,    0x526c7776, 0x40e9, 0x459b, 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28);
DEFINE_GUID(IID_IDXCoreAdapter_,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);
DEFINE_GUID(ATTR_D3D12_GRAPHICS_,       0x0c9ece4d, 0x2f6e, 0x4f01, 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1);

typedef struct { uint32_t nodeIndex, segmentGroup; } DXCoreMemGroup_;
typedef struct { uint64_t budget, currentUsage, availableForReservation, currentReservation; } DXCoreMemBudget_;

typedef struct IDXCoreAdapter_ IDXCoreAdapter_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXCoreAdapter_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreAdapter_ *);
    ULONG   (WINAPI *Release)(IDXCoreAdapter_ *);
    BOOL    (WINAPI *IsValid)(IDXCoreAdapter_ *);
    BOOL    (WINAPI *IsAttributeSupported)(IDXCoreAdapter_ *, const GUID *);
    BOOL    (WINAPI *IsPropertySupported)(IDXCoreAdapter_ *, uint32_t);
    HRESULT (WINAPI *GetProperty)(IDXCoreAdapter_ *, uint32_t, size_t, void *);
    HRESULT (WINAPI *GetPropertySize)(IDXCoreAdapter_ *, uint32_t, size_t *);
    BOOL    (WINAPI *IsQueryStateSupported)(IDXCoreAdapter_ *, uint32_t);
    HRESULT (WINAPI *QueryState)(IDXCoreAdapter_ *, uint32_t, size_t, const void *, size_t, void *);
    BOOL    (WINAPI *IsSetStateSupported)(IDXCoreAdapter_ *, uint32_t);
    HRESULT (WINAPI *SetState)(IDXCoreAdapter_ *, uint32_t, size_t, const void *, size_t, const void *);
    HRESULT (WINAPI *GetFactory)(IDXCoreAdapter_ *, const GUID *, void **);
} IDXCoreAdapterVtbl_;
struct IDXCoreAdapter_ { const IDXCoreAdapterVtbl_ *lpVtbl; };

typedef struct IDXCoreAdapterList_ IDXCoreAdapterList_;
typedef struct {
    HRESULT  (WINAPI *QueryInterface)(IDXCoreAdapterList_ *, const GUID *, void **);
    ULONG    (WINAPI *AddRef)(IDXCoreAdapterList_ *);
    ULONG    (WINAPI *Release)(IDXCoreAdapterList_ *);
    HRESULT  (WINAPI *GetAdapter)(IDXCoreAdapterList_ *, uint32_t, const GUID *, void **);
    uint32_t (WINAPI *GetAdapterCount)(IDXCoreAdapterList_ *);
    BOOL     (WINAPI *IsStale)(IDXCoreAdapterList_ *);
    HRESULT  (WINAPI *GetFactory)(IDXCoreAdapterList_ *, const GUID *, void **);
    HRESULT  (WINAPI *Sort)(IDXCoreAdapterList_ *, uint32_t, const uint32_t *);
    BOOL     (WINAPI *IsAdapterPreferenceSupported)(IDXCoreAdapterList_ *, uint32_t);
} IDXCoreAdapterListVtbl_;
struct IDXCoreAdapterList_ { const IDXCoreAdapterListVtbl_ *lpVtbl; };

typedef struct IDXCoreAdapterFactory_ IDXCoreAdapterFactory_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXCoreAdapterFactory_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreAdapterFactory_ *);
    ULONG   (WINAPI *Release)(IDXCoreAdapterFactory_ *);
    HRESULT (WINAPI *CreateAdapterList)(IDXCoreAdapterFactory_ *, uint32_t, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *GetAdapterByLuid)(IDXCoreAdapterFactory_ *, const LUID *, const GUID *, void **);
    BOOL    (WINAPI *IsNotificationTypeSupported)(IDXCoreAdapterFactory_ *, uint32_t);
    HRESULT (WINAPI *RegisterEventNotification)(IDXCoreAdapterFactory_ *, void *, uint32_t, void *, void *, uint32_t *);
    HRESULT (WINAPI *UnregisterEventNotification)(IDXCoreAdapterFactory_ *, uint32_t);
} IDXCoreAdapterFactoryVtbl_;
struct IDXCoreAdapterFactory_ { const IDXCoreAdapterFactoryVtbl_ *lpVtbl; };

static void WINAPI dummy_dxcore_cb(uint32_t t, void *o, void *c) { (void)t; (void)o; (void)c; }

static void test_dxcore(void)
{
    HMODULE h = LoadLibraryA("dxcore.dll");
    CHECK(h != NULL, "LoadLibraryA(dxcore.dll)");
    if (!h) return;
    HRESULT (WINAPI *pCreate)(const GUID *, void **) = (void *)GetProcAddress(h, "DXCoreCreateAdapterFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DXCoreCreateAdapterFactory)");
    if (!pCreate) { FreeLibrary(h); return; }

    void *sentinel = (void *)(uintptr_t)0xdeadbeef;
    void *out = sentinel;
    CHECK(pCreate(&IID_IDXCoreAdapterFactory_, NULL) == E_POINTER, "CreateFactory NULL out");
    CHECK(pCreate(&IID_IDXCoreAdapterFactory_, (void **)g_ro_page) == E_POINTER, "CreateFactory RO out");
    CHECK(pCreate(&IID_IDXCoreAdapterFactory_, (void **)g_na_page) == E_POINTER, "CreateFactory NA out");
    CHECK(pCreate(&IID_IDXCoreAdapterFactory_, (void **)(g_split_rw + 4096 - 1)) == E_POINTER, "CreateFactory split out");
    out = sentinel;
    CHECK(pCreate(NULL, &out) == E_POINTER && out == NULL, "CreateFactory NULL iid clears out");
    out = sentinel;
    CHECK(pCreate((const GUID *)g_na_page, &out) == E_POINTER && out == NULL, "CreateFactory NA iid clears out");
    out = sentinel;
    CHECK(pCreate((const GUID *)(g_split_ro + 4096 - 8), &out) == E_POINTER && out == NULL, "CreateFactory split iid clears out");

    IDXCoreAdapterFactory_ *fac = NULL;
    CHECK(pCreate(&IID_IDXCoreAdapterFactory_, (void **)&fac) == S_OK && fac != NULL, "CreateFactory valid");
    if (!fac) { FreeLibrary(h); return; }

    /* Factory QI fault safety + zero ref leak on RO out */
    ULONG r0 = fac->lpVtbl->AddRef(fac);
    CHECK(fac->lpVtbl->QueryInterface(fac, &IID_IDXCoreAdapterFactory_, (void **)g_ro_page) == E_POINTER, "Factory QI RO out");
    CHECK(fac->lpVtbl->QueryInterface(fac, &IID_IDXCoreAdapterFactory_, (void **)g_na_page) == E_POINTER, "Factory QI NA out");
    out = sentinel;
    CHECK(fac->lpVtbl->QueryInterface(fac, (const GUID *)(g_split_ro + 4096 - 8), &out) == E_POINTER && out == NULL, "Factory QI split iid");
    ULONG r1 = fac->lpVtbl->Release(fac);
    CHECK(r1 == r0 - 1, "Factory QI RO out leaked ref (before=%lu after=%lu)", (unsigned long)r0, (unsigned long)r1);

    /* CreateAdapterList fault probes (including >16 chunked filterAttributes split across NA boundary) */
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS_, &IID_IDXCoreAdapterList_, (void **)g_ro_page) == E_POINTER,
          "CreateAdapterList RO out");
    out = sentinel;
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS_, (const GUID *)g_na_page, &out) == E_POINTER && out == NULL,
          "CreateAdapterList NA iid");
    out = sentinel;
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, (const GUID *)g_na_page, &IID_IDXCoreAdapterList_, &out) == E_INVALIDARG && out == NULL,
          "CreateAdapterList NA attrs");
    {
        /* 20 valid GUIDs in last 20*16=320 bytes of RW page + 1 more crossing into NA */
        GUID *attrs = (GUID *)(g_split_rw + 4096 - 20 * sizeof(GUID));
        for (int i = 0; i < 20; i++) attrs[i] = ATTR_D3D12_GRAPHICS_;
        out = sentinel;
        CHECK(fac->lpVtbl->CreateAdapterList(fac, 21, attrs, &IID_IDXCoreAdapterList_, &out) == E_INVALIDARG && out == NULL,
              "CreateAdapterList chunked split attrs");
    }

    IDXCoreAdapterList_ *list = NULL;
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS_, &IID_IDXCoreAdapterList_, (void **)&list) == S_OK && list,
          "CreateAdapterList valid");
    if (list) {
        /* List QI / GetFactory / GetAdapter / Sort fault probes */
        ULONG lr0 = list->lpVtbl->AddRef(list);
        CHECK(list->lpVtbl->QueryInterface(list, &IID_IDXCoreAdapterList_, (void **)g_ro_page) == E_POINTER, "List QI RO out");
        out = sentinel;
        CHECK(list->lpVtbl->QueryInterface(list, (const GUID *)g_na_page, &out) == E_POINTER && out == NULL, "List QI NA iid");
        ULONG lr1 = list->lpVtbl->Release(list);
        CHECK(lr1 == lr0 - 1, "List QI RO out leaked ref");

        CHECK(list->lpVtbl->GetFactory(list, &IID_IDXCoreAdapterFactory_, (void **)g_ro_page) == E_POINTER, "List GetFactory RO out");
        out = sentinel;
        CHECK(list->lpVtbl->GetFactory(list, (const GUID *)g_na_page, &out) == E_POINTER && out == NULL, "List GetFactory NA iid");

        /* Sort chunked split (>64 prefs crossing into NA page) */
        CHECK(list->lpVtbl->Sort(list, 1, (const uint32_t *)g_na_page) == E_INVALIDARG, "List Sort NA");
        {
            uint32_t *prefs = (uint32_t *)(g_split_rw + 4096 - 70 * sizeof(uint32_t));
            for (int i = 0; i < 70; i++) prefs[i] = 0;
            CHECK(list->lpVtbl->Sort(list, 71, prefs) == E_INVALIDARG, "List Sort chunked split");
            CHECK(list->lpVtbl->Sort(list, 70, prefs) == S_OK, "List Sort 70 valid");
        }

        /* RegisterEventNotification fault probes */
        CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 0, (void *)dummy_dxcore_cb, NULL, (uint32_t *)g_ro_page) == E_POINTER,
              "RegisterEventNotification RO cookie");
        CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 0, (void *)dummy_dxcore_cb, NULL, (uint32_t *)g_na_page) == E_POINTER,
              "RegisterEventNotification NA cookie");
        CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 0, (void *)dummy_dxcore_cb, NULL, (uint32_t *)(g_split_rw + 4096 - 2)) == E_POINTER,
              "RegisterEventNotification split cookie");
        uint32_t cookie = 0;
        CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 0, (void *)dummy_dxcore_cb, NULL, &cookie) == S_OK && cookie != 0,
              "RegisterEventNotification valid");
        if (cookie)
            CHECK(fac->lpVtbl->UnregisterEventNotification(fac, cookie) == S_OK, "UnregisterEventNotification valid");

        uint32_t cnt = list->lpVtbl->GetAdapterCount(list);
        CHECK(cnt >= 1, "AdapterCount=%u", cnt);
        if (cnt >= 1) {
            CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_, (void **)g_ro_page) == E_POINTER, "GetAdapter RO out");
            out = sentinel;
            CHECK(list->lpVtbl->GetAdapter(list, 0, (const GUID *)g_na_page, &out) == E_POINTER && out == NULL, "GetAdapter NA iid");

            IDXCoreAdapter_ *ad = NULL;
            CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_, (void **)&ad) == S_OK && ad, "GetAdapter valid");
            if (ad) {
                ULONG ar0 = ad->lpVtbl->AddRef(ad);
                CHECK(ad->lpVtbl->QueryInterface(ad, &IID_IDXCoreAdapter_, (void **)g_ro_page) == E_POINTER, "Adapter QI RO out");
                out = sentinel;
                CHECK(ad->lpVtbl->QueryInterface(ad, (const GUID *)(g_split_ro + 4096 - 8), &out) == E_POINTER && out == NULL, "Adapter QI split iid");
                CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_, (void **)g_ro_page) == E_POINTER, "GetAdapter RO out refcheck");
                ULONG ar1 = ad->lpVtbl->Release(ad);
                CHECK(ar1 == ar0 - 1, "Adapter QI/GetAdapter RO out leaked ref (before=%lu after=%lu)", (unsigned long)ar0, (unsigned long)ar1);

                CHECK(ad->lpVtbl->IsAttributeSupported(ad, (const GUID *)g_na_page) == FALSE, "IsAttributeSupported NA");
                CHECK(ad->lpVtbl->IsAttributeSupported(ad, (const GUID *)(g_split_ro + 4096 - 8)) == FALSE, "IsAttributeSupported split");
                CHECK(ad->lpVtbl->IsAttributeSupported(ad, &ATTR_D3D12_GRAPHICS_) == TRUE, "IsAttributeSupported valid");

                CHECK(ad->lpVtbl->GetPropertySize(ad, 0, (size_t *)g_ro_page) == E_POINTER, "GetPropertySize RO");
                CHECK(ad->lpVtbl->GetPropertySize(ad, 0, (size_t *)g_na_page) == E_POINTER, "GetPropertySize NA");
                CHECK(ad->lpVtbl->GetPropertySize(ad, 0, (size_t *)(g_split_rw + 4096 - 1)) == E_POINTER, "GetPropertySize split");

                CHECK(ad->lpVtbl->GetProperty(ad, 0, sizeof(LUID), g_ro_page) == E_POINTER, "GetProperty RO");
                CHECK(ad->lpVtbl->GetProperty(ad, 0, sizeof(LUID), g_na_page) == E_POINTER, "GetProperty NA");
                CHECK(ad->lpVtbl->GetProperty(ad, 2, 1, g_ro_page) == E_POINTER, "GetProperty DriverDesc short RO");

                LUID luid = { 0, 0 };
                CHECK(ad->lpVtbl->GetProperty(ad, 0, sizeof luid, &luid) == S_OK, "GetProperty LUID");

                DXCoreMemGroup_ grp = { 0, 0 };
                DXCoreMemBudget_ bud = { 0 };
                ULONGLONG res = 0;
                CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, g_na_page, sizeof bud, &bud) == E_POINTER, "QueryState NA in");
                CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud, g_ro_page) == E_POINTER, "QueryState RO out");
                CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, g_split_ro + 4096 - 4, sizeof bud, &bud) == E_POINTER, "QueryState split in");
                CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud, g_split_rw + 4096 - 8) == E_POINTER, "QueryState split out");
                CHECK(ad->lpVtbl->SetState(ad, 1, sizeof grp, g_na_page, sizeof res, &res) == E_POINTER, "SetState NA details");
                CHECK(ad->lpVtbl->SetState(ad, 1, sizeof grp, &grp, sizeof res, g_na_page) == E_POINTER, "SetState NA data");
                CHECK(ad->lpVtbl->SetState(ad, 1, sizeof grp, g_split_ro + 4096 - 4, sizeof res, &res) == E_POINTER, "SetState split details");
                CHECK(ad->lpVtbl->SetState(ad, 1, sizeof grp, &grp, sizeof res, g_split_ro + 4096 - 4) == E_POINTER, "SetState split data");
                CHECK(ad->lpVtbl->SetState(ad, 1, sizeof grp, &grp, sizeof res, &res) == S_OK, "SetState valid");

                /* GetAdapterByLuid fault probes + refcount preservation */
                ULONG gr0 = ad->lpVtbl->AddRef(ad);
                CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, (void **)g_ro_page) == E_POINTER, "GetAdapterByLuid RO out");
                out = sentinel;
                CHECK(fac->lpVtbl->GetAdapterByLuid(fac, (const LUID *)g_na_page, &IID_IDXCoreAdapter_, &out) == E_INVALIDARG && out == NULL,
                      "GetAdapterByLuid NA luid");
                out = sentinel;
                CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, (const GUID *)g_na_page, &out) == E_POINTER && out == NULL,
                      "GetAdapterByLuid NA iid");
                ULONG gr1 = ad->lpVtbl->Release(ad);
                CHECK(gr1 == gr0 - 1, "GetAdapterByLuid RO out leaked ref");

                ad->lpVtbl->Release(ad);
            }
        }
        CHECK(list->lpVtbl->Release(list) == 0, "List Release");
    }
    CHECK(fac->lpVtbl->Release(fac) == 0, "Factory Release");
    FreeLibrary(h);
}

/* ---- 2. hrtfapo.dll (xaudio2_hrtf.cpp) ---- */
DEFINE_GUID(IID_IXAPO_,               0xa410b984, 0x9839, 0x4819, 0xa0, 0xbe, 0x28, 0x56, 0xae, 0x6b, 0x3a, 0xdb);
DEFINE_GUID(IID_IXAPOHrtfParameters_, 0x15b3cd66, 0xe9de, 0x4464, 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55);

typedef struct { float x, y, z; } HrtfPos_;
typedef struct { float element[9]; } HrtfOri_;
typedef struct { int type; float scaling; } HrtfDir_;
typedef struct { HrtfDir_ dir; float order; } HrtfDirCard_;
typedef struct { int type; float maxGain, minGain, unityGainDistance, cutoffDistance; } HrtfDecay_;
typedef struct { HrtfDecay_ *distanceDecay; HrtfDir_ *directivity; } HrtfInit_;
typedef struct { const WAVEFORMATEX *pFormat; UINT32 MaxFrameCount; } XapoLockBuf_;
typedef struct { void *pBuffer; int BufferFlags; UINT32 ValidFrameCount; } XapoProcBuf_;

typedef struct IXAPO_ IXAPO_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXAPO_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXAPO_ *);
    ULONG   (WINAPI *Release)(IXAPO_ *);
    HRESULT (WINAPI *GetRegistrationProperties)(IXAPO_ *, void **);
    HRESULT (WINAPI *IsInputFormatSupported)(IXAPO_ *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *IsOutputFormatSupported)(IXAPO_ *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *Initialize)(IXAPO_ *, const void *, UINT32);
    void    (WINAPI *Reset)(IXAPO_ *);
    HRESULT (WINAPI *LockForProcess)(IXAPO_ *, UINT32, const XapoLockBuf_ *, UINT32, const XapoLockBuf_ *);
    void    (WINAPI *UnlockForProcess)(IXAPO_ *);
    void    (WINAPI *Process)(IXAPO_ *, UINT32, const XapoProcBuf_ *, UINT32, XapoProcBuf_ *, BOOL);
    UINT32  (WINAPI *CalcInputFrames)(IXAPO_ *, UINT32);
    UINT32  (WINAPI *CalcOutputFrames)(IXAPO_ *, UINT32);
} IXAPOVtbl_;
struct IXAPO_ { const IXAPOVtbl_ *lpVtbl; };

typedef struct IHrtfParams_ IHrtfParams_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IHrtfParams_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IHrtfParams_ *);
    ULONG   (WINAPI *Release)(IHrtfParams_ *);
    HRESULT (WINAPI *SetSourcePosition)(IHrtfParams_ *, const HrtfPos_ *);
    HRESULT (WINAPI *SetSourceOrientation)(IHrtfParams_ *, const HrtfOri_ *);
    HRESULT (WINAPI *SetSourceGain)(IHrtfParams_ *, float);
    HRESULT (WINAPI *SetEnvironment)(IHrtfParams_ *, int);
} IHrtfParamsVtbl_;
struct IHrtfParams_ { const IHrtfParamsVtbl_ *lpVtbl; };

static void test_hrtfapo(void)
{
    HMODULE h = LoadLibraryA("hrtfapo.dll");
    CHECK(h != NULL, "LoadLibraryA(hrtfapo.dll)");
    if (!h) return;

    HRESULT (WINAPI *pCreate)(const HrtfInit_ *, IXAPO_ **) = (void *)GetProcAddress(h, "CreateHrtfApo");
    HRESULT (WINAPI *pCreateDS)(const HrtfInit_ *, UINT32, IXAPO_ **) = (void *)GetProcAddress(h, "CreateHrtfApoWithDatasetType");
    HRESULT (WINAPI *pCreateFac)(void **) = (void *)GetProcAddress(h, "CreateHrtfEngineFactory");
    CHECK(pCreate && pCreateDS && pCreateFac, "resolve hrtfapo exports");
    if (!pCreate || !pCreateDS || !pCreateFac) { FreeLibrary(h); return; }

    /* CreateHrtfApo / WithDatasetType / EngineFactory fault probes */
    CHECK(pCreate(NULL, NULL) == E_INVALIDARG, "CreateHrtfApo NULL out");
    CHECK(pCreate(NULL, (IXAPO_ **)g_ro_page) == E_POINTER, "CreateHrtfApo RO out");
    CHECK(pCreate(NULL, (IXAPO_ **)g_na_page) == E_POINTER, "CreateHrtfApo NA out");
    CHECK(pCreateDS(NULL, 0, NULL) == E_INVALIDARG, "CreateHrtfApoDS NULL out");
    CHECK(pCreateDS(NULL, 0, (IXAPO_ **)g_ro_page) == E_POINTER, "CreateHrtfApoDS RO out");
    CHECK(pCreateFac(NULL) == E_POINTER, "CreateHrtfEngineFactory NULL");
    CHECK(pCreateFac((void **)g_ro_page) == E_POINTER, "CreateHrtfEngineFactory RO");

    IXAPO_ *apo = (IXAPO_ *)(uintptr_t)0xdeadbeef;
    CHECK(pCreate((const HrtfInit_ *)g_na_page, &apo) == E_POINTER && apo == NULL, "CreateHrtfApo NA init");
    {
        /* Truncated HrtfDirectivityCardioid across page boundary */
        HrtfDir_ *trunc_dir = (HrtfDir_ *)(g_split_rw + 4096 - sizeof(HrtfDir_));
        trunc_dir->type = 1; /* Cardioid */
        trunc_dir->scaling = 0.5f;
        HrtfInit_ init = { NULL, trunc_dir };
        apo = (IXAPO_ *)(uintptr_t)0xdeadbeef;
        CHECK(pCreate(&init, &apo) == E_POINTER && apo == NULL, "CreateHrtfApo split cardioid");
    }

    /* Factory CreateInstance fault probes */
    IClassFactory *cf = NULL;
    CHECK(pCreateFac((void **)&cf) == S_OK && cf != NULL, "CreateHrtfEngineFactory valid");
    if (cf) {
        void *obj = (void *)(uintptr_t)0xdeadbeef;
        CHECK(IClassFactory_CreateInstance(cf, NULL, (REFIID)g_na_page, &obj) == E_POINTER && obj == NULL, "CF CreateInstance NA iid");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IXAPO_, (void **)g_ro_page) == E_POINTER, "CF CreateInstance RO out");
        obj = (void *)(uintptr_t)0xdeadbeef;
        CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)cf, &IID_IUnknown, &obj) == CLASS_E_NOAGGREGATION && obj == NULL,
              "CF CreateInstance outer -> NOAGG");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IXAPO_, (void **)&apo) == S_OK && apo != NULL, "CF CreateInstance valid");
        IClassFactory_Release(cf);
    }
    if (!apo) { FreeLibrary(h); return; }

    /* HrtfApo QI / GetRegistrationProperties fault probes */
    ULONG r0 = apo->lpVtbl->AddRef(apo);
    CHECK(apo->lpVtbl->QueryInterface(apo, &IID_IXAPO_, (void **)g_ro_page) == E_POINTER, "HrtfApo QI RO out");
    CHECK(apo->lpVtbl->QueryInterface(apo, &IID_IXAPOHrtfParameters_, (void **)g_ro_page) == E_POINTER, "HrtfApo QI params RO out");
    ULONG r1 = apo->lpVtbl->Release(apo);
    CHECK(r1 == r0 - 1, "HrtfApo QI RO out leaked ref (before=%lu after=%lu)", (unsigned long)r0, (unsigned long)r1);

    CHECK(apo->lpVtbl->GetRegistrationProperties(apo, NULL) == E_POINTER, "GetRegProps NULL");
    CHECK(apo->lpVtbl->GetRegistrationProperties(apo, (void **)g_ro_page) == E_POINTER, "GetRegProps RO");
    void *reg = NULL;
    CHECK(apo->lpVtbl->GetRegistrationProperties(apo, &reg) == S_OK && reg != NULL, "GetRegProps valid");
    if (reg) CoTaskMemFree(reg);

    /* IsInputFormatSupported / IsOutputFormatSupported: single-pass WAVEFORMATEXTENSIBLE tail fault! */
    WAVEFORMATEX wf_in = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    WAVEFORMATEX wf_out = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    WAVEFORMATEX *sup = (WAVEFORMATEX *)(uintptr_t)0xdeadbeef;
    CHECK(apo->lpVtbl->IsInputFormatSupported(apo, &wf_out, &wf_in, (WAVEFORMATEX **)g_ro_page) == E_POINTER, "IsInFmt RO sup");
    CHECK(apo->lpVtbl->IsInputFormatSupported(apo, (const WAVEFORMATEX *)g_na_page, &wf_in, &sup) == E_POINTER && sup == NULL,
          "IsInFmt NA other");
    CHECK(apo->lpVtbl->IsInputFormatSupported(apo, NULL, (const WAVEFORMATEX *)g_na_page, &sup) == E_POINTER && sup == NULL,
          "IsInFmt NA f");
    {
        /* Place WAVEFORMATEX with wFormatTag=0xFFFE, cbSize=22 right before NA page -> tail faults! */
        WAVEFORMATEX *trunc_ext = (WAVEFORMATEX *)(g_split_rw + 4096 - sizeof(WAVEFORMATEX));
        *trunc_ext = wf_in;
        trunc_ext->wFormatTag = WAVE_FORMAT_EXTENSIBLE;
        trunc_ext->cbSize = 22;
        sup = (WAVEFORMATEX *)(uintptr_t)0xdeadbeef;
        HRESULT hr = apo->lpVtbl->IsInputFormatSupported(apo, NULL, trunc_ext, &sup);
        CHECK(hr == E_POINTER && sup == NULL, "IsInFmt split WAVEFORMATEXTENSIBLE tail hr=0x%08lx", (unsigned long)hr);
    }
    CHECK(apo->lpVtbl->IsInputFormatSupported(apo, &wf_out, &wf_in, NULL) == S_OK, "IsInFmt valid");
    CHECK(apo->lpVtbl->IsOutputFormatSupported(apo, &wf_in, &wf_out, NULL) == S_OK, "IsOutFmt valid");

    /* LockForProcess + Process fault safety + functional roundtrip */
    XapoLockBuf_ lin = { &wf_in, 64 }, lout = { &wf_out, 64 };
    CHECK(apo->lpVtbl->LockForProcess(apo, 1, (const XapoLockBuf_ *)g_na_page, 1, &lout) == E_INVALIDARG, "LockForProcess NA in");
    CHECK(apo->lpVtbl->LockForProcess(apo, 1, &lin, 1, &lout) == S_OK, "LockForProcess valid");

    float in_pcm[32], out_pcm[64];
    for (int i = 0; i < 32; i++) in_pcm[i] = 0.25f;
    memset(out_pcm, 0, sizeof out_pcm);
    XapoProcBuf_ pin = { in_pcm, 1, 32 };
    XapoProcBuf_ pout = { out_pcm, 0, 0 };
    /* Faulty Process calls must not crash */
    apo->lpVtbl->Process(apo, 1, (const XapoProcBuf_ *)g_na_page, 1, &pout, TRUE);
    apo->lpVtbl->Process(apo, 1, &pin, 1, (XapoProcBuf_ *)g_ro_page, TRUE);
    apo->lpVtbl->Process(apo, 1, &pin, 1, (XapoProcBuf_ *)(g_split_rw + 4096 - 4), TRUE);
    /* Valid Process call */
    apo->lpVtbl->Process(apo, 1, &pin, 1, &pout, TRUE);
    CHECK(pout.ValidFrameCount == 32 && pout.BufferFlags == 1, "Process valid frames=%u flags=%d", pout.ValidFrameCount, pout.BufferFlags);

    /* HrtfParams fault probes */
    IHrtfParams_ *hp = NULL;
    CHECK(apo->lpVtbl->QueryInterface(apo, &IID_IXAPOHrtfParameters_, (void **)&hp) == S_OK && hp != NULL, "QI HrtfParams");
    if (hp) {
        CHECK(hp->lpVtbl->QueryInterface(hp, &IID_IXAPOHrtfParameters_, (void **)g_ro_page) == E_POINTER, "HrtfParams QI RO");
        CHECK(hp->lpVtbl->SetSourcePosition(hp, (const HrtfPos_ *)g_na_page) == E_POINTER, "SetSourcePosition NA");
        CHECK(hp->lpVtbl->SetSourcePosition(hp, (const HrtfPos_ *)(g_split_ro + 4096 - 4)) == E_POINTER, "SetSourcePosition split");
        CHECK(hp->lpVtbl->SetSourceOrientation(hp, (const HrtfOri_ *)g_na_page) == E_POINTER, "SetSourceOrientation NA");
        CHECK(hp->lpVtbl->SetSourceOrientation(hp, (const HrtfOri_ *)(g_split_ro + 4096 - 16)) == E_POINTER, "SetSourceOrientation split");
        HrtfPos_ pos = { 0.5f, 0.0f, -1.0f };
        CHECK(hp->lpVtbl->SetSourcePosition(hp, &pos) == S_OK, "SetSourcePosition valid");
        CHECK(hp->lpVtbl->SetSourceGain(hp, -6.0f) == S_OK, "SetSourceGain valid");
        CHECK(hp->lpVtbl->SetEnvironment(hp, 2) == S_OK, "SetEnvironment valid");
        hp->lpVtbl->Release(hp);
    }

    apo->lpVtbl->UnlockForProcess(apo);
    CHECK(apo->lpVtbl->Release(apo) == 0, "HrtfApo Release");
    FreeLibrary(h);
}

/* ---- 3. amd_ags_x64 / amd_ags_x86 (src/amd_ags.cpp) ---- */
#ifdef _WIN64
#define AGS_DLL_NAME "amd_ags_x64.dll"
#else
#define AGS_DLL_NAME "amd_ags_x86.dll"
#endif
#define AGS_MAKE_VER(a, b, c) ((int)(((unsigned)(a) << 22) | ((unsigned)(b) << 12) | (unsigned)(c)))

typedef struct {
    const char *driverVersion;
    const char *radeonSoftwareVersion;
    int numDevices;
    void *devices;
} AgsGpuInfo600_;

static void test_amd_ags(void)
{
    HMODULE h = LoadLibraryA(AGS_DLL_NAME);
    CHECK(h != NULL, "LoadLibraryA(%s)", AGS_DLL_NAME);
    if (!h) return;

    int (__cdecl *pInit)(void **, const void *, void *) = (void *)GetProcAddress(h, "agsInit");
    int (__cdecl *pInitialize)(int, const void *, void **, void *) = (void *)GetProcAddress(h, "agsInitialize");
    int (__cdecl *pDeInit)(void *) = (void *)GetProcAddress(h, "agsDeInit");
    int (__cdecl *pGetGPUInfo)(void *, void *) = (void *)GetProcAddress(h, "agsGetGPUInfo");
    int (__cdecl *pCheckVer)(const char *, unsigned) = (void *)GetProcAddress(h, "agsCheckDriverVersion");
    int (__cdecl *pCreateBuf)(void *, const void *, const void *, void **) = (void *)GetProcAddress(h, "agsDriverExtensionsDX11_CreateBuffer");
    int (__cdecl *pDx11Create)(void *, const void *, const void *, void *) = (void *)GetProcAddress(h, "agsDriverExtensionsDX11_CreateDevice");
    int (__cdecl *pDx12Create)(void *, const void *, const void *, void *) = (void *)GetProcAddress(h, "agsDriverExtensionsDX12_CreateDevice");
    int (__cdecl *pPushMarker)(void *, void *, const char *) = (void *)GetProcAddress(h, "agsDriverExtensionsDX12_PushMarker");
    CHECK(pInit && pInitialize && pDeInit && pGetGPUInfo && pCheckVer && pCreateBuf && pDx11Create && pDx12Create && pPushMarker,
          "resolve amd_ags exports");
    if (!pInit || !pInitialize || !pDeInit || !pGetGPUInfo || !pCheckVer || !pCreateBuf) { FreeLibrary(h); return; }

    /* Fault-safe probes on agsInit / agsInitialize (multi-out non-clobber on bad gpu_info!) */
    void *sentinel = (void *)(uintptr_t)0xdeadbeef;
    void *ctx = sentinel;
    CHECK(pInit(NULL, NULL, NULL) != 0, "agsInit NULL ctx");
    CHECK(pInit((void **)g_ro_page, NULL, NULL) != 0, "agsInit RO ctx");
    CHECK(pInit((void **)g_na_page, NULL, NULL) != 0, "agsInit NA ctx");
    ctx = sentinel;
    CHECK(pInit(&ctx, NULL, g_ro_page) != 0 && ctx == sentinel, "agsInit RO gpu_info must not clobber ctx");
    ctx = sentinel;
    CHECK(pInit(&ctx, NULL, g_split_rw + 4096 - 8) != 0 && ctx == sentinel, "agsInit split gpu_info must not clobber ctx");

    int v600 = AGS_MAKE_VER(6, 0, 0);
    CHECK(pInitialize(v600, NULL, NULL, NULL) != 0, "agsInitialize NULL ctx");
    CHECK(pInitialize(v600, NULL, (void **)g_ro_page, NULL) != 0, "agsInitialize RO ctx");
    ctx = sentinel;
    CHECK(pInitialize(v600, NULL, &ctx, g_ro_page) != 0 && ctx == sentinel, "agsInitialize RO gpu_info must not clobber ctx");
    ctx = sentinel;
    CHECK(pInitialize(v600, NULL, &ctx, g_split_rw + 4096 - 8) != 0 && ctx == sentinel, "agsInitialize split gpu_info must not clobber ctx");

    /* agsCheckDriverVersion fault safety */
    CHECK(pCheckVer(NULL, (unsigned)AGS_MAKE_VER(23, 0, 0)) == 2, "agsCheckDriverVersion NULL -> UNDEFINED");
    CHECK(pCheckVer((const char *)g_na_page, (unsigned)AGS_MAKE_VER(23, 0, 0)) == 2, "agsCheckDriverVersion NA -> UNDEFINED");
    CHECK(pCheckVer("24.1.1", (unsigned)AGS_MAKE_VER(23, 12, 0)) == 0, "agsCheckDriverVersion newer -> OK");
    CHECK(pCheckVer("22.1.1", (unsigned)AGS_MAKE_VER(23, 12, 0)) == 1, "agsCheckDriverVersion older -> OLDER");

    /* ags_dx11_create_not_supported com_clear fault safety */
    void *buf_out = sentinel;
    CHECK(pCreateBuf(NULL, NULL, NULL, (void **)g_ro_page) != 0, "CreateBuffer RO out");
    CHECK(pCreateBuf(NULL, NULL, NULL, (void **)g_na_page) != 0, "CreateBuffer NA out");
    CHECK(pCreateBuf(NULL, NULL, NULL, &buf_out) != 0 && buf_out == NULL, "CreateBuffer valid out cleared");

    /* If an AMD GPU is present, also verify GPUInfo600 padding zeroing & deinit */
    AgsGpuInfo600_ gi;
    memset(&gi, 0xCC, sizeof gi);
    ctx = NULL;
    int r = pInitialize(v600, NULL, &ctx, &gi);
    if (r == 0 && ctx) {
#ifdef _WIN64
        /* Check the 4 padding bytes after numDevices (offset 20..23) were zeroed, not 0xCC or stack garbage */
        uint32_t pad = 0xFFFFFFFFu;
        memcpy(&pad, (const BYTE *)&gi + offsetof(AgsGpuInfo600_, numDevices) + sizeof(int), 4);
        CHECK(pad == 0, "GPUInfo600 padding leaked: 0x%08x", pad);
#endif
        CHECK(pGetGPUInfo(ctx, g_ro_page) != 0, "agsGetGPUInfo RO");
        CHECK(pDx11Create(ctx, g_na_page, NULL, g_ro_page) != 0, "DX11 CreateDevice NA/RO");
        CHECK(pDx12Create(ctx, g_na_page, NULL, g_ro_page) != 0, "DX12 CreateDevice NA/RO");
        CHECK(pPushMarker(ctx, NULL, (const char *)g_na_page) != 0, "DX12 PushMarker NA");
        CHECK(pDeInit(ctx) == 0, "agsDeInit valid");
    } else {
        CHECK(ctx == NULL, "agsInitialize failed without AMD GPU clears ctx");
    }
    CHECK(pDeInit(NULL) == 0, "agsDeInit NULL");
    CHECK(pDeInit((void *)(uintptr_t)0x1234) != 0, "agsDeInit bogus");

    FreeLibrary(h);
}

#ifdef _WIN64
/* ---- 4. x64 XMM6-15 callee-saved preservation check ---- */
static void test_xmm_preservation(void)
{
    uint64_t expected[10][2], after[10][2];
    for (int i = 0; i < 10; i++) {
        expected[i][0] = 0xA1B2C3D400000000ULL | (uint64_t)(i + 6);
        expected[i][1] = 0x5566778800000000ULL | (uint64_t)(i + 0x16);
    }
    HMODULE hdx = LoadLibraryA("dxcore.dll");
    HRESULT (WINAPI *pCreate)(const GUID *, void **) = hdx ? (void *)GetProcAddress(hdx, "DXCoreCreateAdapterFactory") : NULL;
    IDXCoreAdapterFactory_ *fac = NULL;
    if (pCreate) {
        __asm__ volatile(
            "movdqu 0(%0), %%xmm6\n\t"
            "movdqu 16(%0), %%xmm7\n\t"
            "movdqu 32(%0), %%xmm8\n\t"
            "movdqu 48(%0), %%xmm9\n\t"
            "movdqu 64(%0), %%xmm10\n\t"
            "movdqu 80(%0), %%xmm11\n\t"
            "movdqu 96(%0), %%xmm12\n\t"
            "movdqu 112(%0), %%xmm13\n\t"
            "movdqu 128(%0), %%xmm14\n\t"
            "movdqu 144(%0), %%xmm15\n\t"
            :: "r"(expected) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15");
        (void)pCreate(&IID_IDXCoreAdapterFactory_, (void **)&fac);
        __asm__ volatile(
            "movdqu %%xmm6, 0(%0)\n\t"
            "movdqu %%xmm7, 16(%0)\n\t"
            "movdqu %%xmm8, 32(%0)\n\t"
            "movdqu %%xmm9, 48(%0)\n\t"
            "movdqu %%xmm10, 64(%0)\n\t"
            "movdqu %%xmm11, 80(%0)\n\t"
            "movdqu %%xmm12, 96(%0)\n\t"
            "movdqu %%xmm13, 112(%0)\n\t"
            "movdqu %%xmm14, 128(%0)\n\t"
            "movdqu %%xmm15, 144(%0)\n\t"
            :: "r"(after) : "memory");
        CHECK(memcmp(expected, after, sizeof expected) == 0, "XMM6-15 clobbered across DXCoreCreateAdapterFactory");
        if (fac) fac->lpVtbl->Release(fac);
    }
    if (hdx) FreeLibrary(hdx);
}
#endif

int main(void)
{
    init_guard_pages();
    test_dxcore();
    test_hrtfapo();
    test_amd_ags();
#ifdef _WIN64
    test_xmm_preservation();
#endif
    if (g_fails) {
        printf("TEST_H89_P3_COM47_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H89_P3_COM47_1440 OK\n");
    return 0;
}
