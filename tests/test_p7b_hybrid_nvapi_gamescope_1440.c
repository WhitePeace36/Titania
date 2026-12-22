/* Phase 7 Wave 7.1B regression test:
 *  1. Hybrid GPU (PRIME / TITANIA_GPU_PREFERENCE / DRI_PRIME / MESA_VK_DEVICE_SELECT,
 *     DXCore + D3DKMT + IDXGIFactory6::EnumAdapterByGpuPreference ordering & LUID parity,
 *     hardware vs software fallback classification).
 *  2. NVAPI Reflex / HDR / GPU query dispatch + honest non-NVIDIA error codes +
 *     PROTON_ENABLE_NVAPI=0 & card9 NVIDIA DRM detection.
 *  3. AMD AGS (amd_ags_x64 / amd_ags_x86) agsInitialize/agsGetVersionNumber/agsSetDisplayMode/
 *     agsCheckDriverVersion/agsDeInitialize/DX11/DX12 marker guest-pointer probing & ABI parity.
 *  4. Native-Wayland gamescope --expose-wayland interop (GAMESCOPE_WAYLAND_DISPLAY fallback,
 *     fullscreen transition, ClipCursor/SetCursorPos pointer lock invariants, multi-window
 *     launcher owned/modal dialog lifecycle).
 */
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000C
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dxgi1_6.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

#define ST_SUCCESS ((LONG)0x00000000)

/* ---- DXCore C interfaces ---- */
DEFINE_GUID(IID_IDXCoreAdapterFactory_, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
DEFINE_GUID(IID_IDXCoreAdapterList_,    0x526c7776, 0x40e9, 0x459b, 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28);
DEFINE_GUID(IID_IDXCoreAdapter_,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);
DEFINE_GUID(ATTR_D3D12_GRAPHICS_,       0x0c9ece4d, 0x2f6e, 0x4f01, 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1);

typedef struct { uint32_t vendorID, deviceID, subSysID, revision; } DXCoreHardwareID_;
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

typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QUERYADAPTERINFO_;
typedef struct { UINT PhysicalAdapterIndex, VendorID, DeviceID, SubVendorID, SubSystemID, RevisionID, BusType; } KMT_QUERY_DEVICE_IDS_;

typedef HRESULT (WINAPI *dxcore_create_fn)(const GUID *, void **);
typedef LONG (WINAPI *kmt_fn)(void *);

static void write_text(const char *path, const char *s)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0, len = (DWORD)strlen(s);
        CHECK(WriteFile(h, s, len, &wr, NULL) && wr == len);
        CloseHandle(h);
    }
}

static void mk_card(const char *root, const char *card, const char *bdf,
                    const char *ven, const char *dev, const char *sven, const char *sdev,
                    const char *rev, const char *vram)
{
    char p[512];
    snprintf(p, sizeof p, "%s\\%s", root, card); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\%s\\device", root, card); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\%s\\device\\vendor", root, card); write_text(p, ven);
    snprintf(p, sizeof p, "%s\\%s\\device\\device", root, card); write_text(p, dev);
    snprintf(p, sizeof p, "%s\\%s\\device\\subsystem_vendor", root, card); write_text(p, sven);
    snprintf(p, sizeof p, "%s\\%s\\device\\subsystem_device", root, card); write_text(p, sdev);
    snprintf(p, sizeof p, "%s\\%s\\device\\revision", root, card); write_text(p, rev);
    snprintf(p, sizeof p, "%s\\%s\\device\\class", root, card); write_text(p, "0x030000\n");
    if (bdf) {
        char ue[128];
        snprintf(ue, sizeof ue, "PCI_SLOT_NAME=%s\n", bdf);
        snprintf(p, sizeof p, "%s\\%s\\device\\uevent", root, card); write_text(p, ue);
    }
    if (vram) {
        snprintf(p, sizeof p, "%s\\%s\\device\\mem_info_vram_total", root, card); write_text(p, vram);
        snprintf(p, sizeof p, "%s\\%s\\device\\mem_info_vram_used", root, card); write_text(p, "67108864\n");
    }
}

/* ---- Part 1: Hybrid GPU (DXCore + D3DKMT + IDXGIFactory6::EnumAdapterByGpuPreference) ---- */
static void check_hybrid_adapters(uint32_t expect_ven0, uint32_t expect_dev0, uint8_t expect_igpu0,
                                  uint32_t expect_ven1, uint32_t expect_dev1, uint8_t expect_igpu1)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE dxc = LoadLibraryA("dxcore.dll");
    CHECK(gdi && dxc);
    if (!gdi || !dxc) return;

    kmt_fn pEnum2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn pQAI = (kmt_fn)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    kmt_fn pClose = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    dxcore_create_fn pCreate = (dxcore_create_fn)GetProcAddress(dxc, "DXCoreCreateAdapterFactory");
    CHECK(pEnum2 && pQAI && pClose && pCreate);
    if (!pEnum2 || !pQAI || !pClose || !pCreate) return;

    KMT_ADAPTERINFO_ kmt_ads[4];
    memset(kmt_ads, 0, sizeof kmt_ads);
    KMT_ENUMADAPTERS2_ ea2 = { 4, kmt_ads };
    CHECK(pEnum2(&ea2) == ST_SUCCESS && ea2.NumAdapters == 2u);
    CHECK(kmt_ads[0].AdapterLuid.LowPart == 0x54540001u && kmt_ads[0].AdapterLuid.HighPart == 0);
    CHECK(kmt_ads[1].AdapterLuid.LowPart == 0x54540002u && kmt_ads[1].AdapterLuid.HighPart == 0);

    /* Verify D3DKMT PCI IDs & HybridIntegrated / HybridDiscrete flags */
    for (int i = 0; i < 2; i++) {
        KMT_QUERY_DEVICE_IDS_ ids;
        memset(&ids, 0, sizeof ids);
        KMT_QUERYADAPTERINFO_ q = { kmt_ads[i].hAdapter, 31 /* PHYSICALADAPTERDEVICEIDS */, &ids, sizeof ids };
        CHECK(pQAI(&q) == ST_SUCCESS);
        CHECK(ids.VendorID == (i == 0 ? expect_ven0 : expect_ven1));
        CHECK(ids.DeviceID == (i == 0 ? expect_dev0 : expect_dev1));

        UINT atype = 0;
        KMT_QUERYADAPTERINFO_ qt = { kmt_ads[i].hAdapter, 15 /* ADAPTERTYPE */, &atype, sizeof atype };
        CHECK(pQAI(&qt) == ST_SUCCESS);
        CHECK((atype & (1u << 2)) == 0); /* not SoftwareDevice */
        if (i == 0 ? expect_igpu0 : expect_igpu1) {
            CHECK((atype & (1u << 5)) != 0); /* HybridIntegrated */
            CHECK((atype & (1u << 4)) == 0);
        } else {
            CHECK((atype & (1u << 4)) != 0); /* HybridDiscrete */
            CHECK((atype & (1u << 5)) == 0);
        }
        CHECK(pClose(&kmt_ads[i].hAdapter) == ST_SUCCESS);
    }

    /* Verify DXCore adapter list order, LUID parity, IsHardware, IsIntegrated, and Sort() */
    IDXCoreAdapterFactory_ *fac = NULL;
    CHECK(pCreate(&IID_IDXCoreAdapterFactory_, (void **)&fac) == S_OK && fac);
    if (fac) {
        IDXCoreAdapterList_ *list = NULL;
        CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS_, &IID_IDXCoreAdapterList_, (void **)&list) == S_OK && list);
        if (list) {
            CHECK(list->lpVtbl->GetAdapterCount(list) == 2u);
            for (uint32_t i = 0; i < 2; i++) {
                IDXCoreAdapter_ *ad = NULL;
                CHECK(list->lpVtbl->GetAdapter(list, i, &IID_IDXCoreAdapter_, (void **)&ad) == S_OK && ad);
                if (ad) {
                    LUID luid = { 0, 0 };
                    DXCoreHardwareID_ hw = { 0 };
                    uint8_t is_hw = 0, is_igpu = 0;
                    CHECK(ad->lpVtbl->GetProperty(ad, 0 /* InstanceLuid */, sizeof luid, &luid) == S_OK);
                    CHECK(ad->lpVtbl->GetProperty(ad, 3 /* HardwareID */, sizeof hw, &hw) == S_OK);
                    CHECK(ad->lpVtbl->GetProperty(ad, 11 /* IsHardware */, sizeof is_hw, &is_hw) == S_OK);
                    CHECK(ad->lpVtbl->GetProperty(ad, 12 /* IsIntegrated */, sizeof is_igpu, &is_igpu) == S_OK);
                    CHECK(luid.LowPart == kmt_ads[i].AdapterLuid.LowPart && luid.HighPart == kmt_ads[i].AdapterLuid.HighPart);
                    CHECK(hw.vendorID == (i == 0 ? expect_ven0 : expect_ven1));
                    CHECK(hw.deviceID == (i == 0 ? expect_dev0 : expect_dev1));
                    CHECK(is_hw == 1);
                    CHECK(is_igpu == (i == 0 ? expect_igpu0 : expect_igpu1));
                    ad->lpVtbl->Release(ad);
                }
            }
            /* Sort(HighPerformance) MUST pick discrete 1002:744c first */
            uint32_t pref_hp = 2; /* HighPerformance */
            CHECK(list->lpVtbl->Sort(list, 1, &pref_hp) == S_OK);
            IDXCoreAdapter_ *a0 = NULL;
            CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_, (void **)&a0) == S_OK && a0);
            if (a0) {
                DXCoreHardwareID_ hw = { 0 }; uint8_t ig = 9;
                CHECK(a0->lpVtbl->GetProperty(a0, 3, sizeof hw, &hw) == S_OK && hw.vendorID == 0x1002 && hw.deviceID == 0x744c);
                CHECK(a0->lpVtbl->GetProperty(a0, 12, sizeof ig, &ig) == S_OK && ig == 0);
                a0->lpVtbl->Release(a0);
            }
            /* Sort(MinimumPower) MUST pick integrated 8086:9a49 first */
            uint32_t pref_mp = 1; /* MinimumPower */
            CHECK(list->lpVtbl->Sort(list, 1, &pref_mp) == S_OK);
            a0 = NULL;
            CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_, (void **)&a0) == S_OK && a0);
            if (a0) {
                DXCoreHardwareID_ hw = { 0 }; uint8_t ig = 9;
                CHECK(a0->lpVtbl->GetProperty(a0, 3, sizeof hw, &hw) == S_OK && hw.vendorID == 0x8086 && hw.deviceID == 0x9a49);
                CHECK(a0->lpVtbl->GetProperty(a0, 12, sizeof ig, &ig) == S_OK && ig == 1);
                a0->lpVtbl->Release(a0);
            }
            list->lpVtbl->Release(list);
        }
        fac->lpVtbl->Release(fac);
    }
}

static void test_software_fallback(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE dxc = LoadLibraryA("dxcore.dll");
    CHECK(gdi && dxc);
    if (!gdi || !dxc) return;

    kmt_fn pEnum2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn pQAI = (kmt_fn)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    kmt_fn pClose = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    dxcore_create_fn pCreate = (dxcore_create_fn)GetProcAddress(dxc, "DXCoreCreateAdapterFactory");
    CHECK(pEnum2 && pQAI && pClose && pCreate);
    if (!pEnum2 || !pQAI || !pClose || !pCreate) return;

    KMT_ADAPTERINFO_ ad = { 0 };
    KMT_ENUMADAPTERS2_ ea2 = { 1, &ad };
    CHECK(pEnum2(&ea2) == ST_SUCCESS && ea2.NumAdapters == 1u);
    UINT atype = 0;
    KMT_QUERYADAPTERINFO_ qt = { ad.hAdapter, 15 /* ADAPTERTYPE */, &atype, sizeof atype };
    CHECK(pQAI(&qt) == ST_SUCCESS);
    CHECK((atype & (1u << 2)) != 0); /* SoftwareDevice set on Microsoft Basic Render Driver */
    CHECK(pClose(&ad.hAdapter) == ST_SUCCESS);

    IDXCoreAdapterFactory_ *fac = NULL;
    CHECK(pCreate(&IID_IDXCoreAdapterFactory_, (void **)&fac) == S_OK && fac);
    if (fac) {
        IDXCoreAdapterList_ *list = NULL;
        CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS_, &IID_IDXCoreAdapterList_, (void **)&list) == S_OK && list);
        if (list) {
            IDXCoreAdapter_ *a0 = NULL;
            CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_, (void **)&a0) == S_OK && a0);
            if (a0) {
                uint8_t is_hw = 9;
                CHECK(a0->lpVtbl->GetProperty(a0, 11 /* IsHardware */, sizeof is_hw, &is_hw) == S_OK && is_hw == 0);
                a0->lpVtbl->Release(a0);
            }
            list->lpVtbl->Release(list);
        }
        fac->lpVtbl->Release(fac);
    }
}

static void test_dxgi_factory6_pref(void)
{
    HMODULE hdxgi = LoadLibraryA("dxgi.dll");
    if (!hdxgi) return; /* skipped only when DXVK is explicitly disabled */
    typedef HRESULT (WINAPI *cf1_t)(REFIID, void **);
    cf1_t pCF1 = (cf1_t)GetProcAddress(hdxgi, "CreateDXGIFactory1");
    CHECK(pCF1 != NULL);
    if (pCF1) {
        IDXGIFactory6 *f6 = NULL;
        HRESULT hr = pCF1(&IID_IDXGIFactory6, (void **)&f6);
        CHECK(SUCCEEDED(hr) && f6 != NULL);
        if (SUCCEEDED(hr) && f6) {
            DXGI_GPU_PREFERENCE prefs[3] = {
                DXGI_GPU_PREFERENCE_UNSPECIFIED,
                DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE,
                DXGI_GPU_PREFERENCE_MINIMUM_POWER
            };
            for (int p = 0; p < 3; p++) {
                IDXGIAdapter1 *ad = NULL;
                HRESULT er = IDXGIFactory6_EnumAdapterByGpuPreference(f6, 0, prefs[p], &IID_IDXGIAdapter1, (void **)&ad);
                if (SUCCEEDED(er) && ad) {
                    DXGI_ADAPTER_DESC1 desc;
                    memset(&desc, 0, sizeof desc);
                    CHECK(IDXGIAdapter1_GetDesc1(ad, &desc) == S_OK);
                    CHECK(desc.Description[0] != 0);
                    IDXGIAdapter1_Release(ad);
                }
                IDXGIAdapter1 *bad = (IDXGIAdapter1 *)(ULONG_PTR)0x1;
                CHECK(IDXGIFactory6_EnumAdapterByGpuPreference(f6, 99, prefs[p], &IID_IDXGIAdapter1, (void **)&bad) == DXGI_ERROR_NOT_FOUND);
            }
            IDXGIFactory6_Release(f6);
        }
    }
    FreeLibrary(hdxgi);
}

/* ---- Part 2: NVAPI Reflex / HDR / GPU queries + honest non-NVIDIA errors ---- */
typedef void *(__cdecl *nvapi_qi_t)(unsigned id);
typedef int (__cdecl *nvapi_void_t)(void);
typedef int (__cdecl *nvapi_drvver_t)(unsigned *ver, char *branch);
typedef int (__cdecl *nvapi_enumpg_t)(void **handles, unsigned *count);
typedef int (__cdecl *nvapi_getname_t)(void *gpu, char *name);
typedef int (__cdecl *nvapi_sli_t)(void *dev, void *state);
typedef int (__cdecl *nvapi_sleep_mode_t)(void *dev, void *params);
typedef int (__cdecl *nvapi_sleep_t)(void *dev);
typedef int (__cdecl *nvapi_marker_t)(void *dev, void *params);

static const char *nvapi_dll_name(void)
{
    return sizeof(void *) == 8 ? "nvapi64.dll" : "nvapi.dll";
}

static void test_nvapi_absent(void)
{
    SetLastError(0);
    HMODULE m = LoadLibraryA(nvapi_dll_name());
    CHECK(m == NULL && GetLastError() == ERROR_MOD_NOT_FOUND);
    if (m) FreeLibrary(m);
}

static void test_nvapi_loaded(int expect_non_nvidia)
{
    HMODULE m = LoadLibraryA(nvapi_dll_name());
    CHECK(m != NULL);
    if (!m) return;
    nvapi_qi_t qi = (nvapi_qi_t)GetProcAddress(m, "nvapi_QueryInterface");
    CHECK(qi != NULL);
    if (!qi) { FreeLibrary(m); return; }

    /* Verify Reflex, HDR, and GPU/driver interface IDs resolve via nvapi_QueryInterface */
    nvapi_void_t pInit          = (nvapi_void_t)qi(0x0150E828u);   /* NvAPI_Initialize */
    nvapi_void_t pUnload        = (nvapi_void_t)qi(0xD22BDD7Eu);   /* NvAPI_Unload */
    nvapi_drvver_t pDrvVer      = (nvapi_drvver_t)qi(0x2926AAADu); /* NvAPI_SYS_GetDriverAndBranchVersion */
    nvapi_enumpg_t pEnumGpus    = (nvapi_enumpg_t)qi(0xE5AC921Fu); /* NvAPI_EnumPhysicalGPUs */
    nvapi_getname_t pFullName   = (nvapi_getname_t)qi(0xCEEE8E9Fu);/* NvAPI_GPU_GetFullName */
    void *pMemEx                = qi(0xC0599498u);                 /* NvAPI_GPU_GetMemoryInfoEx */
    nvapi_sli_t pSli            = (nvapi_sli_t)qi(0x4B708B54u);    /* NvAPI_D3D_GetCurrentSLIState */
    nvapi_sleep_mode_t pSetSM   = (nvapi_sleep_mode_t)qi(0xAC1CA9E0u); /* NvAPI_D3D_SetSleepMode */
    void *pGetSS                = qi(0xAEF96CA1u);                 /* NvAPI_D3D_GetSleepStatus */
    nvapi_sleep_t pSleep        = (nvapi_sleep_t)qi(0x852CD1D2u);  /* NvAPI_D3D_Sleep */
    void *pGetLat               = qi(0x1A587F9Cu);                 /* NvAPI_D3D_GetLatency */
    nvapi_marker_t pSetMarker   = (nvapi_marker_t)qi(0xD9984C05u); /* NvAPI_D3D_SetLatencyMarker */
    void *pAsyncMarker          = qi(0x13C98F73u);                 /* NvAPI_D3D12_SetAsyncFrameMarker */
    void *pHdrCtrl              = qi(0x351DA224u);                 /* NvAPI_Disp_HdrColorControl */
    void *pHdrCaps              = qi(0x84F2A8DFu);                 /* NvAPI_Disp_GetHdrCapabilities */

    CHECK(pInit && pUnload && pDrvVer && pEnumGpus && pFullName && pMemEx && pSli);
    CHECK(pSetSM && pGetSS && pSleep && pGetLat && pSetMarker && pAsyncMarker);
    CHECK(pHdrCtrl && pHdrCaps);
    CHECK(qi(0xDEADBEEFu) == NULL);

    int st = pInit();
    if (expect_non_nvidia) {
        CHECK(st == -6); /* NVAPI_NVIDIA_DEVICE_NOT_FOUND */
    } else {
        CHECK(st == 0);
        unsigned ver = 0;
        char branch[64] = { 0 };
        CHECK(pDrvVer(&ver, branch) == 0 && ver > 0);
        CHECK(pDrvVer(NULL, branch) != 0);
        void *gpus[64] = { 0 };
        unsigned ngpu = 0;
        if (pEnumGpus(gpus, &ngpu) == 0 && ngpu > 0) {
            char name[64] = { 0 };
            CHECK(pFullName(gpus[0], name) == 0 && name[0] != 0);
        }
        /* Reflex & SLI NULL-device validation */
        CHECK(pSetSM(NULL, NULL) != 0);
        CHECK(pSleep(NULL) != 0);
        CHECK(pSetMarker(NULL, NULL) != 0);
        CHECK(pSli(NULL, NULL) != 0);
        CHECK(pUnload() == 0);
    }
    FreeLibrary(m);
}

/* ---- Part 3: AMD AGS probing & dual-arch ABI parity ---- */
#define AGS_MAKE_VERSION(a, b, c) (((a) << 22) | ((b) << 12) | (c))
#ifdef _WIN64
__attribute__((noinline))
static int call_depth_check_calleesaved_x64(void *fn, void *bad_ctx)
{
    struct {
        void *fn;          /* 0 */
        void *ctx;         /* 8 */
        uint64_t srdi;     /* 16 */
        uint64_t srsi;     /* 24 */
        uint64_t sx6[2];   /* 32 */
        uint64_t ordi;     /* 48 */
        uint64_t orsi;     /* 56 */
        uint64_t ox6[2];   /* 64 */
    } st = {
        fn, bad_ctx,
        0x1122334455667788ULL,
        0x99AABBCCDDEEFF01ULL,
        { 0xCAFEBABE12345678ULL, 0xDEADBEEF87654321ULL },
        0, 0, { 0, 0 }
    };
    int rc = -1;
    __asm__ volatile(
        "pushq %%rbp\n\t"
        "movq %%rsp, %%rbp\n\t"
        "pushq %%rdi\n\t"
        "pushq %%rsi\n\t"
        "andq $-16, %%rsp\n\t"
        "subq $64, %%rsp\n\t"
        "movdqu %%xmm6, 48(%%rsp)\n\t"
        "movq $0, 32(%%rsp)\n\t"
        "movq 16(%%rbx), %%rdi\n\t"
        "movq 24(%%rbx), %%rsi\n\t"
        "movdqu 32(%%rbx), %%xmm6\n\t"
        "movq 8(%%rbx), %%rcx\n\t"
        "xorl %%edx, %%edx\n\t"
        "movl $1, %%r8d\n\t"
        "xorps %%xmm3, %%xmm3\n\t"
        "call *0(%%rbx)\n\t"
        "movq %%rdi, 48(%%rbx)\n\t"
        "movq %%rsi, 56(%%rbx)\n\t"
        "movdqu %%xmm6, 64(%%rbx)\n\t"
        "movdqu 48(%%rsp), %%xmm6\n\t"
        "leaq -16(%%rbp), %%rsp\n\t"
        "popq %%rsi\n\t"
        "popq %%rdi\n\t"
        "popq %%rbp\n\t"
        : "=a"(rc)
        : "b"(&st)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "memory", "cc");
    return (rc == 2 && st.ordi == st.srdi && st.orsi == st.srsi &&
            st.ox6[0] == st.sx6[0] && st.ox6[1] == st.sx6[1]) ? 1 : 0;
}
#endif
static void test_amd_ags_probing(void)
{
    const char *dll = sizeof(void *) == 8 ? "amd_ags_x64.dll" : "amd_ags_x86.dll";
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL);
    if (!m) return;

    typedef int (__cdecl *ver_t)(void);
    typedef int (__cdecl *init6_t)(int, const void *, void **, void *);
    typedef int (__cdecl *deinit_t)(void *);
    typedef int (__cdecl *getinfo_t)(void *, void *);
    typedef int (__cdecl *chkdrv_t)(const char *, unsigned);
    typedef int (__cdecl *cnt_t)(void *, int *);
    typedef int (__cdecl *mem_t)(void *, int, long long *);
    typedef int (__cdecl *disp_t)(void *, int, int, const void *);
    typedef int (__cdecl *dx11_create_t)(void *, const void *, const void *, void *);
    typedef int (__cdecl *dx11_depth_t)(void *, void *, int, float, float);
    typedef int (__cdecl *dx11_uav_t)(void *, void *);
    typedef int (__cdecl *dx11_mdi_t)(void *, void *, unsigned, void *, unsigned, unsigned);
    typedef int (__cdecl *dx12_create_t)(void *, const void *, const void *, void *);
    typedef int (__cdecl *dx12_marker_t)(void *, void *, const char *);
    typedef int (__cdecl *dx12_pop_t)(void *, void *);

    ver_t pVer = (ver_t)GetProcAddress(m, "agsGetVersionNumber");
    init6_t pInit6 = (init6_t)GetProcAddress(m, "agsInitialize");
    deinit_t pDeInit = (deinit_t)GetProcAddress(m, "agsDeInitialize");
    getinfo_t pGetInfo = (getinfo_t)GetProcAddress(m, "agsGetGPUInfo");
    chkdrv_t pChkDrv = (chkdrv_t)GetProcAddress(m, "agsCheckDriverVersion");
    cnt_t pTotal = (cnt_t)GetProcAddress(m, "agsGetTotalGPUCount");
    mem_t pMem = (mem_t)GetProcAddress(m, "agsGetGPUMemorySize");
    disp_t pDisp = (disp_t)GetProcAddress(m, "agsSetDisplayMode");
    dx11_create_t pDx11 = (dx11_create_t)GetProcAddress(m, "agsDriverExtensionsDX11_CreateDevice");
    dx11_depth_t pDepth = (dx11_depth_t)GetProcAddress(m, "agsDriverExtensionsDX11_SetDepthBounds");
    dx11_uav_t pUavBeg = (dx11_uav_t)GetProcAddress(m, "agsDriverExtensionsDX11_BeginUAVOverlap");
    dx11_mdi_t pMdi = (dx11_mdi_t)GetProcAddress(m, "agsDriverExtensionsDX11_MultiDrawInstancedIndirect");
    dx12_create_t pDx12 = (dx12_create_t)GetProcAddress(m, "agsDriverExtensionsDX12_CreateDevice");
    dx12_marker_t pPush = (dx12_marker_t)GetProcAddress(m, "agsDriverExtensionsDX12_PushMarker");
    dx12_marker_t pSetM = (dx12_marker_t)GetProcAddress(m, "agsDriverExtensionsDX12_SetMarker");
    dx12_pop_t pPop = (dx12_pop_t)GetProcAddress(m, "agsDriverExtensionsDX12_PopMarker");
    CHECK(pVer && pInit6 && pDeInit && pGetInfo && pChkDrv && pTotal && pMem && pDisp && pDx11 && pDepth && pUavBeg && pMdi && pDx12 && pPush && pSetM && pPop);
    if (!pVer || !pInit6 || !pDeInit || !pGetInfo || !pChkDrv || !pTotal || !pMem || !pDisp || !pDx11 || !pDepth || !pUavBeg || !pMdi || !pDx12 || !pPush || !pSetM || !pPop) {
        FreeLibrary(m);
        return;
    }

    CHECK(pVer() >= (int)AGS_MAKE_VERSION(6, 0, 0));

    /* Allocate a NOACCESS guard page for negative guest-pointer probing */
    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL);

    /* agsCheckDriverVersion: valid strings + NULL + unmapped pointer */
    CHECK(pChkDrv("24.10.1", AGS_MAKE_VERSION(23, 1, 0)) == 0);
    CHECK(pChkDrv("22.5.1", AGS_MAKE_VERSION(23, 1, 0)) == 1);
    CHECK(pChkDrv(NULL, AGS_MAKE_VERSION(23, 1, 0)) == 2);
    if (bad) CHECK(pChkDrv((const char *)bad, AGS_MAKE_VERSION(23, 1, 0)) == 2);

    /* agsInitialize: bad version, NULL context, unmapped context, unmapped gpu_info */
    void *ctx = (void *)(ULONG_PTR)0x1234;
    CHECK(pInit6(AGS_MAKE_VERSION(5, 4, 1), NULL, &ctx, NULL) == 2 /* AGS_INVALID_ARGS */);
    CHECK(pInit6(AGS_MAKE_VERSION(6, 3, 0), NULL, NULL, NULL) == 2);
    if (bad) {
        CHECK(pInit6(AGS_MAKE_VERSION(6, 3, 0), NULL, (void **)bad, NULL) == 2);
        CHECK(pInit6(AGS_MAKE_VERSION(6, 3, 0), NULL, &ctx, bad) == 2);
    }

    /* With PROTON_HIDE_AMD_GPU=1 (or no AMD GPU in bwrap), agsInitialize returns AGS_NO_AMD_DRIVER_INSTALLED (6) */
    ctx = (void *)(ULONG_PTR)0x5678;
    int rc = pInit6(AGS_MAKE_VERSION(6, 3, 0), NULL, &ctx, NULL);
    CHECK(rc == 6 && ctx == NULL);

    /* agsDeInitialize: NULL -> 0, bogus/unmapped context -> AGS_INVALID_ARGS (2) without crashing */
    CHECK(pDeInit(NULL) == 0);
    if (bad) CHECK(pDeInit(bad) == 2);
    CHECK(pDeInit((void *)(ULONG_PTR)0x123456) == 2);

    /* Other exports with bogus context / unmapped pointers must fail with AGS_INVALID_ARGS (2), never crash */
    int cnt = -1; long long mem = -1;
    CHECK(pGetInfo(bad, bad) == 2);
    CHECK(pTotal(bad, &cnt) == 2 && cnt == -1);
    CHECK(pMem(bad, 0, &mem) == 2 && mem == -1);
    CHECK(pDisp(bad, 0, 0, bad) == 2);
    CHECK(pDx11(bad, bad, NULL, bad) == 2);
    CHECK(pDx12(bad, bad, NULL, bad) == 2);
    CHECK(pPush(bad, NULL, "frame") == 2);
    CHECK(pSetM(bad, NULL, (const char *)bad) == 2);
    CHECK(pPop(bad, NULL) == 2);

    /* Review finding 1: naked AGS_ENTRY DX11 thunks must safely reject NULL / NOACCESS / bogus context pointers */
    CHECK(pDepth(NULL, NULL, 1, 0.0f, 1.0f) == 2);
    CHECK(pDepth((void *)(ULONG_PTR)0x123456, NULL, 1, 0.0f, 1.0f) == 2);
    if (bad) {
        CHECK(pDepth(bad, NULL, 1, 0.0f, 1.0f) == 2);
        CHECK(pUavBeg(bad, NULL) == 2);
        CHECK(pMdi(bad, NULL, 1, NULL, 0, 16) == 2);
#ifdef _WIN64
        /* Verify MS x64 callee-saved rdi/rsi/xmm6 survive AGS_ENTRY thunk call to tt_ags_is_old */
        CHECK(call_depth_check_calleesaved_x64((void *)pDepth, bad) == 1);
#endif
    }

    if (bad) VirtualFree(bad, 0, MEM_RELEASE);
    FreeLibrary(m);
}

/* ---- Part 4: Native-Wayland gamescope interop invariants ---- */
static void test_gamescope_wayland_invariants(int check_wl_env)
{
    if (check_wl_env) {
        char wd[128] = { 0 };
        DWORD n = GetEnvironmentVariableA("WAYLAND_DISPLAY", wd, sizeof wd);
        CHECK(n > 0 && !strcmp(wd, "gamescope-test-7b"));
    }
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TitaniaP7BLauncher";
    CHECK(RegisterClassA(&wc) != 0);

    /* Main launcher window + fullscreen transition + ClipCursor / SetCursorPos pointer lock */
    HWND main_w = CreateWindowExA(0, wc.lpszClassName, "LauncherMain", WS_OVERLAPPEDWINDOW,
                                  100, 100, 640, 480, NULL, NULL, wc.hInstance, NULL);
    CHECK(main_w != NULL);
    if (!main_w) return;
    ShowWindow(main_w, SW_SHOW);

    /* Fullscreen borderless transition to primary monitor bounds */
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    CHECK(sw > 0 && sh > 0);
    SetWindowLongA(main_w, GWL_STYLE, WS_POPUP | WS_VISIBLE);
    CHECK(SetWindowPos(main_w, HWND_TOP, 0, 0, sw, sh, SWP_FRAMECHANGED | SWP_SHOWWINDOW));
    RECT wr = { 0 };
    CHECK(GetWindowRect(main_w, &wr) && (wr.right - wr.left) == sw && (wr.bottom - wr.top) == sh);

    /* Pointer confinement (ClipCursor) + cursor warp clamping (gamescope pointer-lock path) */
    RECT clip = { 20, 20, 220, 220 };
    CHECK(ClipCursor(&clip));
    RECT got_clip = { 0 };
    CHECK(GetClipCursor(&got_clip) && got_clip.left == 20 && got_clip.top == 20 && got_clip.right == 220 && got_clip.bottom == 220);
    CHECK(SetCursorPos(500, 500));
    POINT pt = { 0, 0 };
    CHECK(GetCursorPos(&pt) && pt.x >= 20 && pt.x < 220 && pt.y >= 20 && pt.y < 220);
    CHECK(ClipCursor(NULL));

    /* Multi-window launcher owned/modal dialog (xdg_toplevel_set_parent + owner disable/re-enable) */
    HWND dlg = CreateWindowExA(WS_EX_DLGMODALFRAME, "#32770", "LauncherModal",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU,
                               150, 150, 320, 200, main_w, NULL, wc.hInstance, NULL);
    CHECK(dlg != NULL);
    if (dlg) {
        CHECK(GetWindow(dlg, GW_OWNER) == main_w);
        EnableWindow(main_w, FALSE);
        ShowWindow(dlg, SW_SHOW);
        CHECK(!IsWindowEnabled(main_w) && IsWindowVisible(dlg));
        /* Detach owner / hide dialog and re-enable main window, then destroy cleanly */
        ShowWindow(dlg, SW_HIDE);
        EnableWindow(main_w, TRUE);
        CHECK(IsWindowEnabled(main_w));
        DestroyWindow(dlg);
    }

    DestroyWindow(main_w);
    UnregisterClassA(wc.lpszClassName, wc.hInstance);
}

static void setup_drm_fixtures(const char *base_w)
{
    char p[512];
    CreateDirectoryA(base_w, NULL);
    snprintf(p, sizeof p, "%s\\hyb", base_w); CreateDirectoryA(p, NULL);
    mk_card(p, "card0", "0000:00:02.0", "0x8086\n", "0x9a49\n", "0x8086\n", "0x0001\n", "0x01\n", NULL);
    mk_card(p, "card1", "0000:03:00.0", "0x1002\n", "0x744c\n", "0x1002\n", "0x0e3a\n", "0xc8\n", "8589934592\n");
    snprintf(p, sizeof p, "%s\\sw", base_w); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\nv9", base_w); CreateDirectoryA(p, NULL);
    mk_card(p, "card9", "0000:01:00.0", "0x10de\n", "0x2684\n", "0x10de\n", "0x16a0\n", "0xa1\n", "25769803776\n");
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--setup-drm")) {
        setup_drm_fixtures(argv[2]);
        return fails ? 1 : 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "--mode")) {
        const char *m = argv[2];
        if (!strcmp(m, "hybrid-default"))        check_hybrid_adapters(0x8086, 0x9a49, 1, 0x1002, 0x744c, 0);
        else if (!strcmp(m, "hybrid-highperf"))  check_hybrid_adapters(0x1002, 0x744c, 0, 0x8086, 0x9a49, 1);
        else if (!strcmp(m, "hybrid-minpower"))  check_hybrid_adapters(0x8086, 0x9a49, 1, 0x1002, 0x744c, 0);
        else if (!strcmp(m, "hybrid-software"))  test_software_fallback();
        else if (!strcmp(m, "dxgi-pref"))        test_dxgi_factory6_pref();
        else if (!strcmp(m, "nvapi-absent"))     test_nvapi_absent();
        else if (!strcmp(m, "nvapi-nonnvidia"))  test_nvapi_loaded(1);
        else if (!strcmp(m, "nvapi-forced"))     test_nvapi_loaded(0);
        else if (!strcmp(m, "ags-probe"))        test_amd_ags_probing();
        else if (!strcmp(m, "gamescope"))        test_gamescope_wayland_invariants(0);
        else if (!strcmp(m, "gamescope-env"))    test_gamescope_wayland_invariants(1);
        else { printf("unknown mode: %s\n", m); return 2; }
        if (!fails) printf("TEST_P7B_MODE_%s OK\n", m);
        else printf("TEST_P7B_MODE_%s FAILED (%d)\n", m, fails);
        return fails ? 1 : 0;
    }

    /* Standalone default checks (no external env required) */
    test_dxgi_factory6_pref();
    test_amd_ags_probing();
    test_gamescope_wayland_invariants(0);
    if (!fails) printf("TEST_P7B_HYBRID_NVAPI_GAMESCOPE_1440 OK\n");
    else printf("TEST_P7B_HYBRID_NVAPI_GAMESCOPE_1440 FAILED (%d)\n", fails);
    return fails ? 1 : 0;
}
