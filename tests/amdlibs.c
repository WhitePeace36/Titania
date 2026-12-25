/* AMD's driver libraries (src/amd_ags.cpp, src/amd_adl.cpp, src/amd_gpu.cpp):
 *   - AGS: the builtin stands in for a game's amd_ags DLL (amdlibs/<ver>/, built by the Makefile with the
 *     version resource or the exports of AGS 3.2, 4.0.3, 5.0.5 ... 6.3.0); each version runs in a child
 *     process ("amdlibs.exe child <dir> <major> <minor> <patch>") and checks that version's structures and
 *     return codes, against the GPU Vulkan reports. With D3D DLLs (DXVK, VKD3D-Proton) also D3D11/D3D12
 *     devices through AGS. PROTON_HIDE_AMD_GPU=1 children check what AGS returns without an AMD GPU.
 *   - ADL (atiadlxx.dll) and amdxc64.dll: present exactly when an AMD GPU is.
 * Struct layouts follow AMD's amd_ags.h of each release and the ADL SDK's adl_structures.h. */
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdbool.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

#define AGS_MAKE_VERSION(a, b, c) (((a) << 22) | ((b) << 12) | (c))
#ifdef _WIN64
#define AGS_NAME "amd_ags_x64.dll"
#else
#define AGS_NAME "amd_ags_x86.dll"
#endif

/* ---- the GPU as Vulkan sees it */
static struct { int found; unsigned vendor, device; char name[256]; } vk_amd;
static void vulkan_gpus(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!vk) { printf("no vulkan-1.dll\n"); return; }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "GetProcAddress(vkGetInstanceProcAddr)");
    if (!gipa) return;
    PFN_vkCreateInstance create = (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance");
    CHECK(create != NULL, "vkGetInstanceProcAddr(vkCreateInstance)");
    if (!create) return;
    VkInstanceCreateInfo ci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO };
    VkInstance inst;
    if (create(&ci, NULL, &inst) != VK_SUCCESS) { printf("no Vulkan instance\n"); return; }
    PFN_vkEnumeratePhysicalDevices enumerate = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceProperties props = (PFN_vkGetPhysicalDeviceProperties)gipa(inst, "vkGetPhysicalDeviceProperties");
    VkPhysicalDevice pd[16]; uint32_t n = 16;
    if (enumerate(inst, &n, pd) < 0) n = 0;
    for (uint32_t i = 0; i < n; i++) {
        VkPhysicalDeviceProperties p;
        props(pd[i], &p);
        printf("vulkan: %04x:%04x %s type %d\n", p.vendorID, p.deviceID, p.deviceName, p.deviceType);
        if (p.vendorID == 0x1002 && !vk_amd.found && (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU || p.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU)) {
            vk_amd.found = 1; vk_amd.vendor = p.vendorID; vk_amd.device = p.deviceID;
            strcpy(vk_amd.name, p.deviceName);
        }
    }
    ((PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance"))(inst, NULL);
}

/* ---- AGS structures */
typedef struct { int offsetX, offsetY, width, height; } AGSRect;
typedef struct {
    char name[256], displayDeviceName[32];
    unsigned int displayFlags;
    int maxResolutionX, maxResolutionY; float maxRefreshRate;
    AGSRect currentResolution, visibleResolution; float currentRefreshRate;
    int eyefinityGridCoordX, eyefinityGridCoordY;
    double chromaticityRedX, chromaticityRedY, chromaticityGreenX, chromaticityGreenY, chromaticityBlueX, chromaticityBlueY,
           chromaticityWhitePointX, chromaticityWhitePointY, screenDiffuseReflectance, screenSpecularReflectance, minLuminance,
           maxLuminance, avgLuminance;
    int logicalDisplayIndex, adlAdapterIndex;
} AGSDisplayInfo5;
typedef struct {
    char name[256], displayDeviceName[32];
    unsigned int isPrimaryDisplay : 1, HDR10 : 1, dolbyVision : 1, freesync : 1, freesyncHDR : 1, eyefinityInGroup : 1,
                 eyefinityPreferredDisplay : 1, eyefinityInPortraitMode : 1, reservedPadding : 24;
    int maxResolutionX, maxResolutionY; float maxRefreshRate;
    AGSRect currentResolution, visibleResolution; float currentRefreshRate;
    int eyefinityGridCoordX, eyefinityGridCoordY;
    double chroma[8], screenDiffuseReflectance, screenSpecularReflectance, minLuminance, maxLuminance, avgLuminance;
    int logicalDisplayIndex, adlAdapterIndex, reserved;
} AGSDisplayInfo6;
typedef struct { int eyefinityEnabled, eyefinityGridWidth, eyefinityGridHeight, eyefinityResolutionX, eyefinityResolutionY, eyefinityBezelCompensated; } Eyefinity;
typedef struct {   /* 5.0, 5.1 */
    int architectureVersion; const char *adapterString; int vendorId, deviceId, revisionId, numCUs, coreClock, memoryClock;
    float teraFlops; int isPrimaryDevice; long long localMemoryInBytes; int numDisplays; AGSDisplayInfo5 *displays; Eyefinity e; int adlAdapterIndex;
} Dev50;
typedef struct {   /* 5.2, 5.3 */
    const char *adapterString; int architectureVersion, vendorId, deviceId, revisionId, numCUs, numROPs, coreClock, memoryClock, memoryBandwidth;
    float teraFlops; int isPrimaryDevice; long long localMemoryInBytes; int numDisplays; AGSDisplayInfo5 *displays; Eyefinity e; int adlAdapterIndex;
} Dev52;
typedef struct {   /* 5.4.0, 5.4.2 */
    const char *adapterString; int asicFamily, isAPU, vendorId, deviceId, revisionId, numCUs, numWGPs, numROPs, coreClock, memoryClock, memoryBandwidth;
    float teraFlops; int isPrimaryDevice; unsigned long long localMemoryInBytes, sharedMemoryInBytes; int numDisplays; AGSDisplayInfo5 *displays;
    Eyefinity e; int adlAdapterIndex;
} Dev540;
typedef struct {   /* 5.4.1 */
    const char *adapterString; int asicFamily, isAPU, vendorId, deviceId, revisionId, numCUs, numWGPs, numROPs, coreClock, memoryClock, memoryBandwidth;
    float teraFlops; int isPrimaryDevice; long long localMemoryInBytes; int numDisplays; AGSDisplayInfo5 *displays; Eyefinity e; int adlAdapterIndex;
} Dev541;
typedef struct {   /* 6.x */
    const char *adapterString; int asicFamily;
    unsigned int isAPU : 1, isPrimaryDevice : 1, isExternal : 1, reservedPadding : 29;
    int vendorId, deviceId, revisionId, numCUs, numWGPs, numROPs, coreClock, memoryClock, memoryBandwidth;
    float teraFlops; unsigned long long localMemoryInBytes, sharedMemoryInBytes; int numDisplays; AGSDisplayInfo6 *displays; Eyefinity e;
    int adlAdapterIndex, reserved;
} Dev6;
typedef struct { int agsVersionMajor, agsVersionMinor, agsVersionPatch, isWACKCompliant; const char *driverVersion, *radeonSoftwareVersion; int numDevices; void *devices; } GPUInfo5;
typedef struct { const char *driverVersion, *radeonSoftwareVersion; int numDevices; void *devices; } GPUInfo6;
typedef struct {
    int agsVersionMajor, agsVersionMinor, agsVersionPatch, architectureVersion; const char *adapterString; int deviceId, revisionId;
    const char *driverVersion, *radeonSoftwareVersion; int iNumCUs, iCoreClock, iMemoryClock; float fTFlops;
} GPUInfo4;
typedef struct {
    int mode;
    double chromaticityRedX, chromaticityRedY, chromaticityGreenX, chromaticityGreenY, chromaticityBlueX, chromaticityBlueY,
           chromaticityWhitePointX, chromaticityWhitePointY, minLuminance, maxLuminance, maxContentLightLevel, maxFrameAverageLightLevel;
    int flags;
} AGSDisplaySettings;
typedef struct { void *pAdapter; int DriverType; HMODULE Software; UINT Flags; const int *pFeatureLevels; UINT FeatureLevels, SDKVersion; const void *pSwapChainDesc; } DX11Create;
typedef struct { const WCHAR *pAppName, *pEngineName; unsigned appVersion, engineVersion, numBreadcrumbMarkers, uavSlot; int crossfireMode; } DX11Ext;
typedef struct { IUnknown *pDevice, *pImmediateContext, *pSwapChain; int FeatureLevel; unsigned extensionsSupported, crossfireGPUCount; void *breadcrumbBuffer; } DX11Ret;
typedef struct { void *pAdapter; GUID iid; int FeatureLevel; } DX12Create;
typedef struct { const WCHAR *pAppName, *pEngineName; unsigned appVersion, engineVersion, uavSlot; } DX12Ext;
typedef struct { IUnknown *pDevice; unsigned extensionsSupported; } DX12Ret;

typedef int (__cdecl *ags_init_t)(void **, const void *, void *);
typedef int (__cdecl *ags_deinit_t)(void *);
typedef int (__cdecl *ags_initialize_t)(int, const void *, void **, void *);
typedef int (__cdecl *ags_version_t)(void);
typedef int (__cdecl *ags_check_t)(const char *, unsigned);
typedef int (__cdecl *ags_display_t)(void *, int, int, const AGSDisplaySettings *);
typedef int (__cdecl *ags_count_t)(void *, int *);
typedef int (__cdecl *ags_memsize_t)(void *, int, long long *);
typedef int (__cdecl *ags_eyefinity_t)(void *, int, void *, int *, void *);
typedef int (__cdecl *ags_dx11_create_t)(void *, const DX11Create *, const DX11Ext *, DX11Ret *);
typedef int (__cdecl *ags_dx11_destroy_t)(void *, IUnknown *, unsigned *, IUnknown *, unsigned *);
typedef int (__cdecl *ags_dx11_depth_t)(void *, IUnknown *, int, float, float);
typedef int (__cdecl *ags_dx11_ctx_t)(void *, IUnknown *);
typedef int (__cdecl *ags_dx12_create_t)(void *, const DX12Create *, const DX12Ext *, DX12Ret *);
typedef int (__cdecl *ags_dx12_destroy_t)(void *, IUnknown *, unsigned *);
typedef int (__cdecl *ags_dx12_marker_t)(void *, void *, const char *);

static const GUID IID_ID3D12Device_ = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };

/* return codes by version */
static int rc_no_amd(int v) { return v >= AGS_MAKE_VERSION(5, 4, 1) ? 6 : v >= AGS_MAKE_VERSION(5, 0, 0) ? 4 : 3; }
static int rc_invalid(int v) { return v >= AGS_MAKE_VERSION(5, 0, 0) ? 2 : 1; }
static int rc_ext(int v) { return v >= AGS_MAKE_VERSION(5, 4, 1) ? 7 : v >= AGS_MAKE_VERSION(5, 0, 0) ? 6 : 5; }

static void check_display5(const AGSDisplayInfo5 *d, int n)
{
    int primary = 0;
    for (int i = 0; i < n; i++) {
        printf("  display %d: \"%s\" %s %dx%d+%d+%d %.1f Hz flags %x lum %.0f-%.0f\n", i, d[i].name, d[i].displayDeviceName, d[i].currentResolution.width,
               d[i].currentResolution.height, d[i].currentResolution.offsetX, d[i].currentResolution.offsetY, d[i].currentRefreshRate, d[i].displayFlags,
               d[i].minLuminance, d[i].maxLuminance);
        CHECK(!strncmp(d[i].displayDeviceName, "\\\\.\\DISPLAY", 11), "displayDeviceName %s", d[i].displayDeviceName);
        CHECK(d[i].currentResolution.width > 0 && d[i].currentResolution.height > 0, "resolution");
        CHECK(d[i].maxResolutionX >= d[i].currentResolution.width || d[i].maxResolutionX > 0, "max resolution %d", d[i].maxResolutionX);
        CHECK(d[i].currentRefreshRate > 1 && d[i].maxRefreshRate >= d[i].currentRefreshRate, "refresh %f/%f", d[i].currentRefreshRate, d[i].maxRefreshRate);
        CHECK(d[i].chromaticityWhitePointX > 0.2 && d[i].chromaticityWhitePointX < 0.4, "white point %f", d[i].chromaticityWhitePointX);
        CHECK(d[i].logicalDisplayIndex == i, "logical index %d", d[i].logicalDisplayIndex);
        primary += d[i].displayFlags & 1;
    }
    CHECK(primary == 1, "%d primary displays", primary);
}

/* D3D11 and D3D12 devices through AGS 5.2+ / 6.x */
static void d3d_through_ags(HMODULE ags, void *ctx, int v, int dx11, int dx12)
{
    ags_dx11_create_t c11 = (ags_dx11_create_t)GetProcAddress(ags, "agsDriverExtensionsDX11_CreateDevice");
    ags_dx11_destroy_t d11 = (ags_dx11_destroy_t)GetProcAddress(ags, "agsDriverExtensionsDX11_DestroyDevice");
    ags_dx12_create_t c12 = (ags_dx12_create_t)GetProcAddress(ags, "agsDriverExtensionsDX12_CreateDevice");
    ags_dx12_destroy_t d12 = (ags_dx12_destroy_t)GetProcAddress(ags, "agsDriverExtensionsDX12_DestroyDevice");
    CHECK(c11 && d11 && c12 && d12, "D3D exports");
    if (!c11 || !d11 || !c12 || !d12) return;
    DX11Ret r11;
    CHECK(c11(ctx, NULL, NULL, &r11) == rc_invalid(v), "DX11_CreateDevice(NULL params)");
    CHECK(c11(NULL, NULL, NULL, &r11) == rc_invalid(v), "DX11_CreateDevice(NULL context)");
    if (dx11 && v >= AGS_MAKE_VERSION(5, 2, 0)) {
        DX11Create cp = { NULL, 1 /* D3D_DRIVER_TYPE_HARDWARE */, NULL, 0, NULL, 0, 7 /* D3D11_SDK_VERSION */, NULL };
        DX11Ext ep = { L"amdlibs", L"titania-test", 1, 1, 0, 7, 0 };
        memset(&r11, 0xCC, sizeof r11);
        int r = c11(ctx, &cp, &ep, &r11);
        CHECK(r == 0 && r11.pDevice && r11.pImmediateContext && !r11.pSwapChain, "DX11_CreateDevice: %d", r);
        if (!r) {
            printf("  D3D11 through AGS: feature level %x, extensions %x\n", r11.FeatureLevel, r11.extensionsSupported);
            CHECK(r11.FeatureLevel >= 0xb000, "feature level %x", r11.FeatureLevel);
            CHECK(r11.crossfireGPUCount == 1, "crossfire GPUs %u", r11.crossfireGPUCount);
            ags_dx11_depth_t depth = (ags_dx11_depth_t)GetProcAddress(ags, "agsDriverExtensionsDX11_SetDepthBounds");
            ags_dx11_ctx_t begin = (ags_dx11_ctx_t)GetProcAddress(ags, "agsDriverExtensionsDX11_BeginUAVOverlap");
            ags_dx11_ctx_t end = (ags_dx11_ctx_t)GetProcAddress(ags, "agsDriverExtensionsDX11_EndUAVOverlap");
            unsigned db = 1u << 3, uav = 1u << 2;   /* the same bits in AGS 5 and 6 */
            if (v >= AGS_MAKE_VERSION(5, 3, 0)) {
                /* DXVK backs depth bounds and UAV overlap (barrier control) on RADV */
                CHECK(r11.extensionsSupported & uav, "UAV overlap not reported: %x", r11.extensionsSupported);
                CHECK(depth(ctx, r11.pImmediateContext, 1, 0.25f, 0.75f) == ((r11.extensionsSupported & db) ? 0 : rc_ext(v)), "SetDepthBounds");
                CHECK(begin(ctx, r11.pImmediateContext) == 0 && end(ctx, r11.pImmediateContext) == 0, "UAV overlap");
                CHECK(begin(NULL, r11.pImmediateContext) == rc_invalid(v), "BeginUAVOverlap(NULL context)");
            } else {   /* 5.2: (context, ...) on the immediate context of the device AGS created */
                typedef int (__cdecl *depth_old_t)(void *, int, float, float);
                typedef int (__cdecl *uav_old_t)(void *);
                CHECK(r11.extensionsSupported & uav, "5.2: UAV overlap not reported: %x", r11.extensionsSupported);
                CHECK(!(r11.extensionsSupported & ~0x1FFFFFu), "5.2: bits past BREADCRUMB_MARKERS: %x", r11.extensionsSupported);
                CHECK(((depth_old_t)depth)(ctx, 1, 0.25f, 0.75f) == ((r11.extensionsSupported & db) ? 0 : rc_ext(v)), "5.2 SetDepthBounds");
                CHECK(((uav_old_t)begin)(ctx) == 0 && ((uav_old_t)end)(ctx) == 0, "5.2 UAV overlap");
            }
            unsigned dref = 99, cref = 99;
            CHECK(d11(ctx, r11.pDevice, &dref, r11.pImmediateContext, &cref) == 0, "DX11_DestroyDevice");
            CHECK(dref == 0, "device references left: %u (context %u)", dref, cref);
        }
    }
    DX12Ret r12;
    CHECK(c12(ctx, NULL, NULL, &r12) == rc_invalid(v), "DX12_CreateDevice(NULL params)");
    if (dx12 && v >= AGS_MAKE_VERSION(5, 2, 0)) {
        DX12Create cp = { NULL, IID_ID3D12Device_, 0xb000 };
        DX12Ext ep = { L"amdlibs", L"titania-test", 1, 1, 7 };
        memset(&r12, 0xCC, sizeof r12);
        int r = c12(ctx, &cp, &ep, &r12);
        CHECK(r == 0 && r12.pDevice, "DX12_CreateDevice: %d", r);
        if (!r) {
            printf("  D3D12 through AGS: extensions %x\n", r12.extensionsSupported);
            CHECK(!(r12.extensionsSupported & ~0x3FFFFu), "unknown extension bits %x", r12.extensionsSupported);
            ags_dx12_marker_t push = (ags_dx12_marker_t)GetProcAddress(ags, "agsDriverExtensionsDX12_PushMarker");
            CHECK(push && push(ctx, NULL, "x") == 0, "PushMarker");
            unsigned refs = 99;
            CHECK(d12(ctx, r12.pDevice, &refs) == 0 && refs == 0, "DX12_DestroyDevice: %u references left", refs);
        }
    }
}

/* ---- fake D3D11 objects (DXVK's extension interfaces): the extension calls of AGS 4.x/5.0, which name no
 * device context, act on the immediate context of the device given to agsDriverExtensionsDX11_Init */
typedef HRESULT (STDMETHODCALLTYPE *qi_t)(IUnknown *, REFIID, void **);
static const GUID IID_ID3D11VkExtDevice_ = { 0x8a6e3c42, 0xf74c, 0x45b7, { 0x82, 0x65, 0xa2, 0x31, 0xb6, 0x77, 0xca, 0x17 } };
static const GUID IID_ID3D11VkExtContext_ = { 0xfd0bca13, 0x5cb6, 0x4c3a, { 0x98, 0x7e, 0x47, 0x50, 0xde, 0x2c, 0xa7, 0x91 } };
static struct { int calls; unsigned n, max, off, stride; int indexed, count; BOOL depth_on; float dmin, dmax; UINT barrier; IUnknown *args; } fx;
static ULONG STDMETHODCALLTYPE fk_addref(IUnknown *o) { (void)o; return 2; }
static ULONG STDMETHODCALLTYPE fk_release(IUnknown *o) { (void)o; return 1; }
static BOOL STDMETHODCALLTYPE fk_ext_support(IUnknown *o, UINT e) { (void)o; return e <= 3; }   /* every DXVK extension */
static void STDMETHODCALLTYPE fk_mdi(IUnknown *o, UINT n, IUnknown *a, UINT off, UINT st) { (void)o; fx.calls++; fx.indexed = 0; fx.count = 0; fx.n = n; fx.args = a; fx.off = off; fx.stride = st; }
static void STDMETHODCALLTYPE fk_mdii(IUnknown *o, UINT n, IUnknown *a, UINT off, UINT st) { fk_mdi(o, n, a, off, st); fx.indexed = 1; }
static void STDMETHODCALLTYPE fk_mdic(IUnknown *o, UINT max, IUnknown *c, UINT coff, IUnknown *a, UINT off, UINT st) { (void)c; (void)coff; fk_mdi(o, 0, a, off, st); fx.count = 1; fx.max = max; }
static void STDMETHODCALLTYPE fk_mdiic(IUnknown *o, UINT max, IUnknown *c, UINT coff, IUnknown *a, UINT off, UINT st) { fk_mdic(o, max, c, coff, a, off, st); fx.indexed = 1; }
static void STDMETHODCALLTYPE fk_depth(IUnknown *o, BOOL on, float mn, float mx) { (void)o; fx.calls++; fx.depth_on = on; fx.dmin = mn; fx.dmax = mx; }
static void STDMETHODCALLTYPE fk_barrier(IUnknown *o, UINT f) { (void)o; fx.calls++; fx.barrier = f; }
static void *fk_extdev_vt[4], *fk_extctx_vt[9], *fk_dev_vt[41], *fk_ctx_vt[3], *fk_buf_vt[11];
static struct { void **vt; } fk_extdev = { fk_extdev_vt }, fk_extctx = { fk_extctx_vt }, fk_dev = { fk_dev_vt }, fk_ctx = { fk_ctx_vt }, fk_buf = { fk_buf_vt };
static UINT fk_buf_size;
static HRESULT STDMETHODCALLTYPE fk_dev_qi(IUnknown *o, REFIID iid, void **out)
{
    (void)o;
    *out = IsEqualGUID(iid, &IID_ID3D11VkExtDevice_) ? (void *)&fk_extdev : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE fk_ctx_qi(IUnknown *o, REFIID iid, void **out)
{
    (void)o;
    *out = IsEqualGUID(iid, &IID_ID3D11VkExtContext_) ? (void *)&fk_extctx : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE fk_none_qi(IUnknown *o, REFIID iid, void **out) { (void)o; (void)iid; *out = NULL; return E_NOINTERFACE; }
static void STDMETHODCALLTYPE fk_get_ctx(IUnknown *o, IUnknown **c) { (void)o; *c = (IUnknown *)&fk_ctx; }
static void STDMETHODCALLTYPE fk_buf_desc(IUnknown *o, UINT *d) { (void)o; memset(d, 0, 24); d[0] = fk_buf_size; }
static void fake_d3d11_init(void)
{
    void **v[] = { fk_extdev_vt, fk_extctx_vt, fk_dev_vt, fk_ctx_vt, fk_buf_vt };
    for (int i = 0; i < 5; i++) { v[i][0] = (void *)fk_none_qi; v[i][1] = (void *)fk_addref; v[i][2] = (void *)fk_release; }
    fk_dev_vt[0] = (void *)fk_dev_qi; fk_dev_vt[40] = (void *)fk_get_ctx;   /* ID3D11Device::GetImmediateContext */
    fk_ctx_vt[0] = (void *)fk_ctx_qi;
    fk_extdev_vt[3] = (void *)fk_ext_support;
    fk_extctx_vt[3] = (void *)fk_mdi; fk_extctx_vt[4] = (void *)fk_mdii; fk_extctx_vt[5] = (void *)fk_mdic; fk_extctx_vt[6] = (void *)fk_mdiic;
    fk_extctx_vt[7] = (void *)fk_depth; fk_extctx_vt[8] = (void *)fk_barrier;
    fk_buf_vt[10] = (void *)fk_buf_desc;   /* ID3D11Buffer::GetDesc */
}

/* bug: before 5.3 every extension returned AGS_EXTENSION_NOT_SUPPORTED (the calls name no device context) */
static void dx11_old_api(HMODULE ags, void *ctx, int v)
{
    typedef int (__cdecl *init_t)(void *, IUnknown *, unsigned, unsigned *);
    typedef int (__cdecl *deinit_t)(void *);
    typedef int (__cdecl *depth_t)(void *, bool, float, float);
    typedef int (__cdecl *uav_t)(void *);
    typedef int (__cdecl *mdi_t)(void *, unsigned, IUnknown *, unsigned, unsigned);
    typedef int (__cdecl *mdic_t)(void *, IUnknown *, unsigned, IUnknown *, unsigned, unsigned);
    init_t init = (init_t)GetProcAddress(ags, "agsDriverExtensionsDX11_Init");
    deinit_t deinit = (deinit_t)GetProcAddress(ags, "agsDriverExtensionsDX11_DeInit");
    depth_t depth = (depth_t)GetProcAddress(ags, "agsDriverExtensionsDX11_SetDepthBounds");
    uav_t begin = (uav_t)GetProcAddress(ags, "agsDriverExtensionsDX11_BeginUAVOverlap"), end = (uav_t)GetProcAddress(ags, "agsDriverExtensionsDX11_EndUAVOverlap");
    mdi_t mdi = (mdi_t)GetProcAddress(ags, "agsDriverExtensionsDX11_MultiDrawInstancedIndirect");
    mdic_t mdic = (mdic_t)GetProcAddress(ags, "agsDriverExtensionsDX11_MultiDrawInstancedIndirectCountIndirect");
    mdic_t mdiic = (mdic_t)GetProcAddress(ags, "agsDriverExtensionsDX11_MultiDrawIndexedInstancedIndirectCountIndirect");
    CHECK(init && deinit && depth && begin && end && mdi && mdic && mdiic, "DX11 extension exports");
    if (!init || !deinit || !depth || !begin || !end || !mdi || !mdic || !mdiic) return;
    fake_d3d11_init();
    unsigned ext = 0xFFFFFFFF;
    CHECK(init(ctx, (IUnknown *)&fk_dev, 7, &ext) == 0, "DX11_Init(fake device)");
    CHECK(ext == 0x3C, "DX11_Init extensions %x (UAV overlap, depth bounds, MDI, MDI count; no deferred-context bits)", ext);
    memset(&fx, 0, sizeof fx);
    CHECK(depth(ctx, true, 0.25f, 0.75f) == 0 && fx.calls == 1 && fx.depth_on && fx.dmin == 0.25f && fx.dmax == 0.75f,
          "SetDepthBounds(context, enabled, min, max): %d calls, %d %f %f", fx.calls, fx.depth_on, fx.dmin, fx.dmax);
    CHECK(begin(ctx) == 0 && fx.barrier == 1 && end(ctx) == 0 && fx.barrier == 0, "Begin/EndUAVOverlap(context)");
    CHECK(mdi(ctx, 3, (IUnknown *)&fk_buf, 16, 32) == 0 && fx.n == 3 && fx.off == 16 && fx.stride == 32 && !fx.indexed, "MultiDrawInstancedIndirect");
    /* bug: the last draw was dropped when the buffer ends right after its arguments: 16 + 32 bytes = 2 draws of 16 bytes at stride 32 */
    fk_buf_size = 48;
    CHECK(mdic(ctx, NULL, 0, (IUnknown *)&fk_buf, 0, 32) == 0 && fx.count && fx.max == 2, "MDI count: max draws %u, expected 2", fx.max);
    fk_buf_size = 52;   /* indexed arguments: 20 bytes */
    CHECK(mdiic(ctx, NULL, 0, (IUnknown *)&fk_buf, 0, 32) == 0 && fx.indexed && fx.max == 2, "indexed MDI count: max draws %u, expected 2", fx.max);
    fk_buf_size = 19;
    CHECK(mdiic(ctx, NULL, 0, (IUnknown *)&fk_buf, 0, 32) == 0 && fx.max == 0, "indexed MDI count, short buffer: %u", fx.max);
    fk_buf_size = 48;
    CHECK(mdic(ctx, NULL, 0, (IUnknown *)&fk_buf, 64, 32) == 0 && fx.max == 0, "MDI count, offset past the end: %u", fx.max);
    CHECK(depth(NULL, true, 0, 1) == rc_invalid(v), "SetDepthBounds(NULL)");
    CHECK(deinit(ctx) == 0, "DX11_DeInit");
    int calls = fx.calls;
    CHECK(depth(ctx, true, 0, 1) == rc_ext(v) && fx.calls == calls, "SetDepthBounds after DX11_DeInit");
    CHECK(init(ctx, NULL, 7, &ext) == 0 && ext == 0, "DX11_Init(NULL device)");
}

static int child(const char *dir, int ma, int mi, int pa, int dx11, int dx12)
{
    int v = AGS_MAKE_VERSION(ma, mi, pa);
    int amd = vk_amd.found && !getenv("PROTON_HIDE_AMD_GPU");
    char path[MAX_PATH], full[MAX_PATH], got[MAX_PATH];
    snprintf(path, sizeof path, "%s\\" AGS_NAME, dir);
    GetFullPathNameA(path, MAX_PATH, full, NULL);
    printf("AGS %d.%d.%d (%s)%s\n", ma, mi, pa, full, amd ? "" : ", no AMD GPU");
    HMODULE h = LoadLibraryA(full);
    CHECK(h != NULL, "LoadLibrary %s: %lu", full, GetLastError());
    if (!h) return fails;
    /* the game's file stays the module's name */
    CHECK(GetModuleFileNameA(h, got, MAX_PATH) && !_stricmp(got, full), "GetModuleFileName: %s", got);
    ags_version_t ver = (ags_version_t)GetProcAddress(h, "agsGetVersionNumber");
    ags_init_t init = (ags_init_t)GetProcAddress(h, "agsInit");
    ags_deinit_t deinit = (ags_deinit_t)GetProcAddress(h, "agsDeInit");
    CHECK(ver && init && deinit, "exports");
    if (!ver || !init || !deinit) return fails;
    /* Proton's own DLL (a prefix Proton made) names no version: agsInit assumes 5.4.1, agsGetVersionNumber the newest */
    int proton = strstr(dir, "proton") != NULL;
    CHECK(ver() == (proton ? AGS_MAKE_VERSION(6, 3, 1) : v), "agsGetVersionNumber %x, expected %x", ver(), v);
    void *ctx = (void *)1;
    if (ma == 3) {   /* not supported: AGS_FAILURE, not the game's DLL */
        GPUInfo5 gi;
        CHECK(init(&ctx, NULL, &gi) == 1, "AGS 3 agsInit");
        return fails;
    }
    if (ma == 4) {
        GPUInfo4 gi;
        memset(&gi, 0xCC, sizeof gi);
        CHECK(init(NULL, NULL, &gi) == rc_invalid(v), "agsInit(NULL)");
        int r = init(&ctx, NULL, &gi);
        if (!amd) { CHECK(r == rc_no_amd(v) && !ctx, "agsInit without AMD GPU: %d %p", r, ctx); return fails; }
        CHECK(r == 0 && ctx, "agsInit: %d", r);
        if (r) return fails;
        CHECK(gi.agsVersionMajor == 4 && gi.agsVersionMinor == 0 && gi.agsVersionPatch == 3, "version %d.%d.%d", gi.agsVersionMajor, gi.agsVersionMinor, gi.agsVersionPatch);
        CHECK(gi.adapterString && !strcmp(gi.adapterString, vk_amd.name), "adapter %s", gi.adapterString);
        CHECK((unsigned)gi.deviceId == vk_amd.device, "device %x", gi.deviceId);
        CHECK(gi.architectureVersion == 2 /* GCN */, "architecture %d", gi.architectureVersion);
        CHECK(gi.driverVersion && !strncmp(gi.driverVersion, "99.", 3) && gi.radeonSoftwareVersion && !strcmp(gi.radeonSoftwareVersion, "99.10.2"), "driver version");
        printf("  %s: %d CUs, %d/%d MHz, %.2f TFLOPS\n", gi.adapterString, gi.iNumCUs, gi.iCoreClock, gi.iMemoryClock, gi.fTFlops);
        ags_count_t total = (ags_count_t)GetProcAddress(h, "agsGetTotalGPUCount");
        ags_memsize_t mem = (ags_memsize_t)GetProcAddress(h, "agsGetGPUMemorySize");
        ags_eyefinity_t eyef = (ags_eyefinity_t)GetProcAddress(h, "agsGetEyefinityConfigInfo");
        int n = 0; long long size = 0;
        CHECK(total(ctx, &n) == 0 && n >= 1, "agsGetTotalGPUCount %d", n);
        CHECK(total(ctx, NULL) == rc_invalid(v), "agsGetTotalGPUCount(NULL)");
        CHECK(mem(ctx, 0, &size) == 0 && size > 0, "agsGetGPUMemorySize");
        CHECK(mem(ctx, n, &size) == rc_invalid(v), "agsGetGPUMemorySize(bad index)");
        CHECK(eyef(ctx, 0, NULL, NULL, NULL) == rc_ext(v), "agsGetEyefinityConfigInfo");
        dx11_old_api(h, ctx, v);
        CHECK(deinit(ctx) == 0, "agsDeInit");
        return fails;
    }
    GPUInfo5 g5; GPUInfo6 g6;
    int r;
    if (ma == 5) {
        CHECK(init(NULL, NULL, &g5) == rc_invalid(v), "agsInit(NULL)");
        memset(&g5, 0xCC, sizeof g5);
        r = init(&ctx, NULL, &g5);
    } else {
        ags_initialize_t initialize = (ags_initialize_t)GetProcAddress(h, "agsInitialize");
        ags_deinit_t deinitialize = (ags_deinit_t)GetProcAddress(h, "agsDeInitialize");
        CHECK(initialize && deinitialize, "6.x exports");
        CHECK(initialize(v, NULL, NULL, &g6) == 2, "agsInitialize(NULL context)");
        CHECK(initialize(AGS_MAKE_VERSION(5, 4, 2), NULL, &ctx, &g6) == 2, "agsInitialize(5.4.2)");
        CHECK(initialize(AGS_MAKE_VERSION(6, 4, 0), NULL, &ctx, &g6) == 2, "agsInitialize(6.4.0): unknown layouts");
        memset(&g6, 0xCC, sizeof g6);
        r = initialize(v, NULL, &ctx, &g6);
        deinit = deinitialize;
    }
    if (!amd) { CHECK(r == rc_no_amd(v) && !ctx, "agsInit without AMD GPU: %d %p", r, ctx); return fails; }
    CHECK(r == 0 && ctx, "agsInit/agsInitialize: %d", r);
    if (r) return fails;
    int ndev = ma == 5 ? g5.numDevices : g6.numDevices;
    const char *drv = ma == 5 ? g5.driverVersion : g6.driverVersion, *sw = ma == 5 ? g5.radeonSoftwareVersion : g6.radeonSoftwareVersion;
    CHECK(drv && !strncmp(drv, "99.", 3) && sw && !strcmp(sw, "99.10.2"), "driver version");
    if (ma == 5) CHECK(g5.agsVersionMajor == ma && g5.agsVersionMinor == mi && g5.agsVersionPatch == pa, "version %d.%d.%d", g5.agsVersionMajor, g5.agsVersionMinor, g5.agsVersionPatch);
    CHECK(ndev >= 1, "%d devices", ndev);
    /* the AMD GPU in the version's layout */
    int found = 0, primary = 0, ndisp = 0;
    for (int i = 0; i < ndev; i++) {
        const char *name; int vendor, device, cus, core, family = -1; long long mem; int isprim, nd; void *disp;
        if (v < AGS_MAKE_VERSION(5, 2, 0)) { Dev50 *d = (Dev50 *)g5.devices + i; name = d->adapterString; vendor = d->vendorId; device = d->deviceId; cus = d->numCUs; core = d->coreClock; mem = d->localMemoryInBytes; isprim = d->isPrimaryDevice; nd = d->numDisplays; disp = d->displays; CHECK(d->architectureVersion == (vendor == 0x1002 ? 2 : 0), "architecture"); }
        else if (v < AGS_MAKE_VERSION(5, 4, 0)) { Dev52 *d = (Dev52 *)g5.devices + i; name = d->adapterString; vendor = d->vendorId; device = d->deviceId; cus = d->numCUs; core = d->coreClock; mem = d->localMemoryInBytes; isprim = d->isPrimaryDevice; nd = d->numDisplays; disp = d->displays; }
        else if (v == AGS_MAKE_VERSION(5, 4, 1)) { Dev541 *d = (Dev541 *)g5.devices + i; name = d->adapterString; vendor = d->vendorId; device = d->deviceId; cus = d->numCUs; core = d->coreClock; mem = d->localMemoryInBytes; isprim = d->isPrimaryDevice; nd = d->numDisplays; disp = d->displays; family = d->asicFamily; }
        else if (ma == 5) { Dev540 *d = (Dev540 *)g5.devices + i; name = d->adapterString; vendor = d->vendorId; device = d->deviceId; cus = d->numCUs; core = d->coreClock; mem = (long long)d->localMemoryInBytes; isprim = d->isPrimaryDevice; nd = d->numDisplays; disp = d->displays; family = d->asicFamily; }
        else { Dev6 *d = (Dev6 *)g6.devices + i; name = d->adapterString; vendor = d->vendorId; device = d->deviceId; cus = d->numCUs; core = d->coreClock; mem = (long long)d->localMemoryInBytes; isprim = d->isPrimaryDevice; nd = d->numDisplays; disp = d->displays; family = d->asicFamily; }
        printf("  device %d: %04x:%04x \"%s\" %d CUs %d MHz %lld MiB family %d%s, %d displays\n", i, vendor, device, name, cus, core, mem >> 20, family, isprim ? " primary" : "", nd);
        primary += isprim;
        if (vendor == 0x1002 && (unsigned)device == vk_amd.device && name && !strcmp(name, vk_amd.name)) {
            found = 1;
            CHECK(mem > 0, "local memory");
            if (family >= 0) {
                int cap = v < AGS_MAKE_VERSION(6, 0, 0) ? 7 : v < AGS_MAKE_VERSION(6, 1, 0) ? 8 : v < AGS_MAKE_VERSION(6, 3, 0) ? 9 : 10;
                CHECK(family >= 2 && family <= cap, "asicFamily %d (at most %d)", family, cap);
            }
        }
        if (nd) {
            ndisp += nd;
            if (ma == 5) check_display5((AGSDisplayInfo5 *)disp, nd);
            else {
                AGSDisplayInfo6 *d6 = (AGSDisplayInfo6 *)disp;
                int p = 0;
                for (int k = 0; k < nd; k++) { printf("  display %d: \"%s\" %s %dx%d %.1f Hz HDR10 %d\n", k, d6[k].name, d6[k].displayDeviceName, d6[k].currentResolution.width, d6[k].currentResolution.height, d6[k].currentRefreshRate, d6[k].HDR10); p += d6[k].isPrimaryDisplay; CHECK(d6[k].currentResolution.width > 0, "6.x resolution"); }
                CHECK(p == 1, "%d primary displays", p);
            }
        }
    }
    CHECK(found, "the AMD GPU Vulkan reports (%04x \"%s\") is not listed", vk_amd.device, vk_amd.name);
    CHECK(primary == 1, "%d primary devices", primary);
    if (v >= AGS_MAKE_VERSION(5, 3, 0)) {
        ags_check_t chk = (ags_check_t)GetProcAddress(h, "agsCheckDriverVersion");
        CHECK(chk("99.10.2", AGS_MAKE_VERSION(99, 10, 2)) == 0, "agsCheckDriverVersion equal");
        CHECK(chk("99.10.2", AGS_MAKE_VERSION(18, 8, 2)) == 0, "agsCheckDriverVersion newer");
        CHECK(chk("99.10.2", AGS_MAKE_VERSION(100, 0, 0)) == 1, "agsCheckDriverVersion older");
        CHECK(chk(NULL, 0) == 2 && chk("unknown", 0) == 2, "agsCheckDriverVersion undefined");
    }
    if (v >= AGS_MAKE_VERSION(6, 3, 0)) {
        int (__cdecl *gpuinfo)(void *, GPUInfo6 *) = (int (__cdecl *)(void *, GPUInfo6 *))GetProcAddress(h, "agsGetGPUInfo");
        GPUInfo6 again;
        CHECK(gpuinfo(ctx, &again) == 0 && again.numDevices == g6.numDevices && again.devices == g6.devices, "agsGetGPUInfo");
        CHECK(gpuinfo(ctx, NULL) == 2, "agsGetGPUInfo(NULL)");
    }
    /* display modes: SDR always; Dolby Vision never; out-of-range indices */
    ags_display_t mode = (ags_display_t)GetProcAddress(h, "agsSetDisplayMode");
    AGSDisplaySettings s;
    memset(&s, 0, sizeof s);
    CHECK(mode(ctx, 0, 0, NULL) == rc_invalid(v), "agsSetDisplayMode(NULL)");
    CHECK(mode(ctx, 99, 0, &s) == rc_invalid(v), "agsSetDisplayMode(bad device)");
    CHECK(mode(NULL, 0, 0, &s) == rc_invalid(v), "agsSetDisplayMode(NULL context)");
    if (ndisp) {
        CHECK(mode(ctx, 0, 99, &s) == rc_invalid(v), "agsSetDisplayMode(bad display)");
        int r2 = mode(ctx, 0, 0, &s);
        CHECK(r2 == 0, "agsSetDisplayMode(SDR): %d", r2);
        s.mode = v < AGS_MAKE_VERSION(5, 1, 0) ? 3 : v < AGS_MAKE_VERSION(5, 3, 0) ? 4 : 5;   /* Dolby Vision */
        CHECK(mode(ctx, 0, 0, &s) == rc_ext(v), "agsSetDisplayMode(Dolby Vision)");
        s.mode = 77;
        CHECK(mode(ctx, 0, 0, &s) == rc_invalid(v), "agsSetDisplayMode(unknown mode)");
    }
    if (v < AGS_MAKE_VERSION(5, 1, 0)) dx11_old_api(h, ctx, v);
    d3d_through_ags(h, ctx, v, dx11, dx12);
    CHECK(deinit(ctx) == 0, "agsDeInit");
    CHECK(deinit(NULL) == 0, "agsDeInit(NULL)");
    return fails;
}

/* ---- ADL */
typedef void *(__stdcall *adl_malloc_t)(int);
static void *__stdcall adl_alloc(int n) { return malloc((size_t)n); }
typedef struct {
    int iSize, iAdapterIndex; char strUDID[256]; int iBusNumber, iDeviceNumber, iFunctionNumber, iVendorID;
    char strAdapterName[256], strDisplayName[256]; int iPresent, iExist; char strDriverPath[256], strDriverPathExt[256], strPNPString[256]; int iOSDisplayIndex;
} AdapterInfo;
typedef struct { char strDriverVer[256], strCatalystVersion[256], strCrimsonVersion[256], strCatalystWebLink[256]; } ADLVersionsInfoX2;
typedef struct { int iGCGen, iNumCUs, iNumPEsPerCU, iNumSIMDs, iNumROPs, iReserved[11]; } ADLGraphicCoreInfo;
typedef struct { long long iMemorySize; char strMemoryType[256]; long long iMemoryBandwidth; } ADLMemoryInfo;
typedef struct { int iDisplayLogicalIndex, iDisplayPhysicalIndex, iDisplayLogicalAdapterIndex, iDisplayPhysicalAdapterIndex; } ADLDisplayID;
typedef struct { ADLDisplayID displayID; int iDisplayControllerIndex; char strDisplayName[256], strDisplayManufacturerName[256]; int iDisplayType, iDisplayOutputType, iDisplayConnector, iDisplayInfoMask, iDisplayInfoValue; } ADLDisplayInfo;

/* the functions games use beyond the basics (implemented in Proton for games): n adapters, nd monitors */
typedef struct { long long iMemorySize; char strMemoryType[256]; long long iMemoryBandwidth, iHyperMemorySize, iInvisibleMemorySize, iVisibleMemorySize; } ADLMemoryInfo2;
typedef struct { AdapterInfo info; int iInfoMask, iInfoValue; } AdapterInfoX2;
typedef struct { int iAdapterIndex; ADLDisplayID displayID; int iXPos, iYPos, iXRes, iYRes, iColourDepth; float fRefreshRate; int iOrientation, iModeFlag, iModeMask, iModeValue; } ADLMode;
typedef struct { int iCaps, iMinRefreshRateInMicroHz, iMaxRefreshRateInMicroHz; unsigned char ucLabelIndex; char cReserved[3]; int iReserved[4]; } ADLFreeSyncCap;
typedef struct { int iMin, iMax, iStep; } ADLOD6ParameterRange;
typedef struct { int iCapabilities, iSupportedStates, iNumberOfPerformanceLevels; ADLOD6ParameterRange sEngineClockRange, sMemoryClockRange; int iExtValue, iExtMask; } ADLOD6Capabilities;
typedef struct { int iNumberOfPerformanceLevels, iExtValue, iExtMask; struct { int iEngineClock, iMemoryClock; } aLevels[2]; } ADLOD6StateInfo2;
typedef struct { int iEngineClock, iMemoryClock, iActivityPercent, iCurrentPerformanceLevel, iCurrentBusSpeed, iCurrentBusLanes, iMaximumBusLanes, iExtValue, iExtMask; } ADLOD6CurrentStatus;
typedef struct { UINT unknown, tf, colorspace, reserved; double green[2], blue[2], red[2], white[2], min_lum, max_lum, max_cll, max_fall; UINT local_dimming; } ADLSourceContentAttributes;
typedef struct { int d[4]; int iDisplayMapIndex, iDisplayTargetMask, iDisplayTargetValue; } ADLDisplayTarget;
static int alloc_calls, alloc_fail_at;
static void *__stdcall adl_alloc_failing(int n) { return ++alloc_calls == alloc_fail_at ? NULL : malloc((size_t)n); }
static void adl_more(HMODULE h, void *ctx, int n, int nd)
{
    int fails0 = fails;
#define F(t, name) __typeof__(t) name = (__typeof__(t))GetProcAddress(h, #name); CHECK(name != NULL, #name)
    F(int (__cdecl *)(void *, int, ADLVersionsInfoX2 *), ADL2_Graphics_VersionsX3_Get);
    F(int (__cdecl *)(void *, int *), ADL2_Adapter_Primary_Get);
    F(int (__cdecl *)(int *), ADL_Adapter_Primary_Get);
    F(int (__cdecl *)(void *, int, ADLMemoryInfo2 *), ADL2_Adapter_MemoryInfo2_Get);
    F(int (__cdecl *)(void *, int, int *, AdapterInfoX2 **), ADL2_Adapter_AdapterInfoX4_Get);
    F(int (__cdecl *)(void *, int, int, int *, ADLMode **), ADL2_Display_Modes_Get);
    F(int (__cdecl *)(int, int, int *, ADLMode **), ADL_Display_Modes_Get);
    F(int (__cdecl *)(void *, int, int, ADLFreeSyncCap *), ADL2_Display_FreeSync_Cap);
    F(int (__cdecl *)(void *, int, int *, int *, int *, int *), ADL_Adapter_ObservedGameClockInfo_Get);
    F(int (__cdecl *)(void *, int, ADLOD6Capabilities *), ADL2_Overdrive6_Capabilities_Get);
    F(int (__cdecl *)(void *, int, int, ADLOD6StateInfo2 *), ADL2_Overdrive6_StateInfo_Get);
    F(int (__cdecl *)(void *, int, ADLOD6CurrentStatus *), ADL2_Overdrive6_CurrentStatus_Get);
    F(int (__cdecl *)(void *, int, int, ADLDisplayTarget *, int *), ADL2_Display_SLSMapIndex_Get);
    F(int (__cdecl *)(void *, int, int, const ADLSourceContentAttributes *), ADL2_Display_SourceContentAttribute_Set);
    F(int (__cdecl *)(void *, int, int *, void **), ADL2_ApplicationProfiles_HitListsX3_Get);
    F(int (__cdecl *)(void *, HMODULE, const char *), ADL2_Main_Control_IsFunctionValid);
    F(int (__cdecl *)(adl_malloc_t, int, void **), ADL2_Main_Control_Create);
    F(int (__cdecl *)(void *), ADL2_Main_Control_Destroy);
    F(int (__cdecl *)(void *, int, int *, void **, int *, void **, int), ADL2_Display_DisplayMapConfig_Get);
#undef F
    if (fails != fails0) return;
    CHECK(ADL2_Main_Control_IsFunctionValid(ctx, h, "ADL2_Display_Modes_Get") == 1, "IsFunctionValid(Display_Modes_Get)");
    /* VersionsX3: bug: not exported at all */
    ADLVersionsInfoX2 vx;
    CHECK(ADL2_Graphics_VersionsX3_Get(ctx, 0, &vx) == 0 && !strncmp(vx.strDriverVer, "99.", 3) && !strcmp(vx.strCrimsonVersion, "99.10.2"), "VersionsX3_Get");
    CHECK(ADL2_Graphics_VersionsX3_Get(ctx, n, &vx) == -5, "VersionsX3_Get(bad index)");
    CHECK(ADL2_Graphics_VersionsX3_Get(ctx, 0, NULL) == -9, "VersionsX3_Get(NULL)");
    int p = -7, p1 = -7;
    CHECK(ADL2_Adapter_Primary_Get(ctx, &p) == 0 && p >= 0 && p < n, "Primary_Get %d", p);
    CHECK(ADL_Adapter_Primary_Get(&p1) == 0 && p1 == p, "ADL_Adapter_Primary_Get %d", p1);
    CHECK(ADL2_Adapter_Primary_Get(ctx, NULL) == -9, "Primary_Get(NULL)");
    ADLMemoryInfo2 m2;
    memset(&m2, 0xCC, sizeof m2);
    CHECK(ADL2_Adapter_MemoryInfo2_Get(ctx, 0, &m2) == 0 && m2.iMemorySize > 0 && m2.iVisibleMemorySize > 0
          && m2.iVisibleMemorySize + m2.iInvisibleMemorySize == m2.iMemorySize && m2.iHyperMemorySize >= 0, "MemoryInfo2_Get");
    printf("ADL memory2: %lld MiB (%lld visible), %lld MiB shared, %s\n", m2.iMemorySize >> 20, m2.iVisibleMemorySize >> 20, m2.iHyperMemorySize >> 20, m2.strMemoryType);
    CHECK(ADL2_Adapter_MemoryInfo2_Get(ctx, -1, &m2) == -5 && ADL2_Adapter_MemoryInfo2_Get(ctx, 0, NULL) == -9, "MemoryInfo2_Get errors");
    AdapterInfoX2 *x4 = NULL; int nx = -1;
    CHECK(ADL2_Adapter_AdapterInfoX4_Get(ctx, -1, &nx, &x4) == 0 && nx == n && x4, "AdapterInfoX4_Get(all): %d", nx);
    if (x4) { for (int i = 0; i < nx; i++) CHECK(x4[i].info.iSize == (int)sizeof *x4 && x4[i].info.iAdapterIndex == i && x4[i].info.iVendorID == 1002, "X4 adapter %d", i); free(x4); }
    x4 = NULL;
    CHECK(ADL2_Adapter_AdapterInfoX4_Get(ctx, n - 1, NULL, &x4) == 0 && x4 && x4[0].info.iAdapterIndex == n - 1, "AdapterInfoX4_Get(one, no count)");
    free(x4);
    CHECK(ADL2_Adapter_AdapterInfoX4_Get(ctx, n, &nx, &x4) == -5, "AdapterInfoX4_Get(bad index)");
    CHECK(ADL2_Adapter_AdapterInfoX4_Get(ctx, -1, NULL, &x4) == -9 && ADL2_Adapter_AdapterInfoX4_Get(ctx, 0, &nx, NULL) == -9, "AdapterInfoX4_Get(NULL)");
    int base = 0, game = 0, boost = 0, mem = 0;
    CHECK(ADL_Adapter_ObservedGameClockInfo_Get(ctx, 0, &base, &game, &boost, &mem) == 0 && boost > 0 && base > 0 && base <= boost && mem > 0, "ObservedGameClockInfo %d/%d/%d/%d", base, game, boost, mem);
    CHECK(ADL_Adapter_ObservedGameClockInfo_Get(NULL, 0, &base, &game, &boost, &mem) == 0, "ObservedGameClockInfo(ADL 1 context)");
    CHECK(ADL_Adapter_ObservedGameClockInfo_Get(ctx, 0, &base, NULL, &boost, &mem) == -9, "ObservedGameClockInfo(NULL)");
    int nm = -1; ADLMode *modes = NULL;
    CHECK(ADL2_Display_Modes_Get(ctx, -1, -1, &nm, &modes) == 0 && nm == nd && (!nd || modes), "Display_Modes_Get(all) %d", nm);
    for (int i = 0; i < nm; i++) {
        printf("ADL mode %d: adapter %d display %d %dx%d+%d+%d %.2f Hz\n", i, modes[i].iAdapterIndex, modes[i].displayID.iDisplayLogicalIndex, modes[i].iXRes, modes[i].iYRes, modes[i].iXPos, modes[i].iYPos, modes[i].fRefreshRate);
        CHECK(modes[i].iXRes > 0 && modes[i].iYRes > 0 && modes[i].fRefreshRate > 1 && modes[i].iColourDepth == 32, "mode %d", i);
    }
    free(modes); modes = NULL;
    if (nd) {
        CHECK(ADL_Display_Modes_Get(0, 0, &nm, &modes) == 0 && nm == 1 && modes && modes[0].iAdapterIndex == 0, "ADL_Display_Modes_Get(0, 0)");
        free(modes); modes = NULL;
        CHECK(ADL2_Display_Modes_Get(ctx, 0, nd, &nm, &modes) == -7, "Display_Modes_Get(bad display)");
        ADLFreeSyncCap fs;
        memset(&fs, 0xCC, sizeof fs);
        CHECK(ADL2_Display_FreeSync_Cap(ctx, 0, 0, &fs) == 0 && (fs.iCaps & 0x30) == 0x30, "FreeSync_Cap %x", fs.iCaps);
        printf("ADL FreeSync: caps %#x, %.1f-%.1f Hz, label %d\n", fs.iCaps, fs.iMinRefreshRateInMicroHz / 1e6, fs.iMaxRefreshRateInMicroHz / 1e6, fs.ucLabelIndex);
        if (fs.iCaps & 1) CHECK((fs.iCaps & 6) == 6 && fs.iMaxRefreshRateInMicroHz >= fs.iMinRefreshRateInMicroHz && fs.iMinRefreshRateInMicroHz > 0 && fs.ucLabelIndex == 1, "FreeSync range");
        else CHECK(!fs.iMinRefreshRateInMicroHz == !(fs.iCaps & 4) && fs.ucLabelIndex == 0, "no FreeSync");
        CHECK(ADL2_Display_FreeSync_Cap(ctx, 0, nd, &fs) == -7 && ADL2_Display_FreeSync_Cap(ctx, 0, 0, NULL) == -9 && ADL2_Display_FreeSync_Cap(ctx, n, 0, &fs) == -5, "FreeSync_Cap errors");
        ADLSourceContentAttributes a;
        memset(&a, 0, sizeof a);
        a.unknown = 2; a.tf = 1; a.colorspace = 1;   /* sRGB */
        CHECK(ADL2_Display_SourceContentAttribute_Set(ctx, 0, 0, &a) == 0, "SourceContentAttribute_Set(sRGB)");
        a.tf = 0x40; a.colorspace = 0x200;   /* Dolby Vision */
        CHECK(ADL2_Display_SourceContentAttribute_Set(ctx, 0, 0, &a) == -8, "SourceContentAttribute_Set(Dolby Vision)");
        CHECK(ADL2_Display_SourceContentAttribute_Set(ctx, 0, nd, &a) == -7 && ADL2_Display_SourceContentAttribute_Set(ctx, 0, 0, NULL) == -9, "SourceContentAttribute_Set errors");
        /* bug: when the second allocation failed, the first block was lost (the program frees what it got) */
        void *c2 = NULL, *maps = NULL, *targets = NULL; int nmaps = -1, nt = -1;
        CHECK(ADL2_Main_Control_Create(adl_alloc_failing, 1, &c2) == 0, "ADL2 context with a failing allocator");
        alloc_calls = 0; alloc_fail_at = 2;
        CHECK(ADL2_Display_DisplayMapConfig_Get(c2, -1, &nmaps, &maps, &nt, &targets, 0) == -1 && maps && !targets && nmaps == 0, "DisplayMapConfig_Get, second allocation fails: maps %p", maps);
        free(maps);
        alloc_fail_at = 0;
        ADL2_Main_Control_Destroy(c2);
    }
    CHECK(ADL2_Display_Modes_Get(ctx, n, -1, &nm, &modes) == -5 && ADL2_Display_Modes_Get(ctx, 0, -1, NULL, &modes) == -9, "Display_Modes_Get errors");
    ADLOD6Capabilities oc;
    int r = ADL2_Overdrive6_Capabilities_Get(ctx, 0, &oc);
    CHECK(r == 0 || r == -8, "Overdrive6_Capabilities_Get %d", r);
    if (!r) {
        printf("ADL OD6: caps %#x, engine %d-%d, memory %d-%d (10 kHz)\n", oc.iCapabilities, oc.sEngineClockRange.iMin, oc.sEngineClockRange.iMax, oc.sMemoryClockRange.iMin, oc.sMemoryClockRange.iMax);
        CHECK(oc.iSupportedStates == 1 && oc.iNumberOfPerformanceLevels == 2 && oc.sEngineClockRange.iMax >= oc.sEngineClockRange.iMin && oc.sEngineClockRange.iMin > 0, "OD6 caps");
        ADLOD6StateInfo2 si;
        memset(&si, 0xCC, sizeof si);
        si.iNumberOfPerformanceLevels = 2;
        CHECK(ADL2_Overdrive6_StateInfo_Get(ctx, 0, 1, &si) == 0 && si.iNumberOfPerformanceLevels == 2 && si.aLevels[0].iEngineClock == oc.sEngineClockRange.iMin
              && si.aLevels[1].iEngineClock == oc.sEngineClockRange.iMax, "OD6 StateInfo");
        memset(&si, 0xCC, sizeof si);
        si.iNumberOfPerformanceLevels = 1;   /* room for one level: the second stays untouched */
        CHECK(ADL2_Overdrive6_StateInfo_Get(ctx, 0, 1, &si) == 0 && si.iNumberOfPerformanceLevels == 1 && si.aLevels[1].iEngineClock == (int)0xCCCCCCCC, "OD6 StateInfo, one level");
        si.iNumberOfPerformanceLevels = 0;
        CHECK(ADL2_Overdrive6_StateInfo_Get(ctx, 0, 1, &si) == -4, "OD6 StateInfo, no room");
        si.iNumberOfPerformanceLevels = 2;
        CHECK(ADL2_Overdrive6_StateInfo_Get(ctx, 0, 2, &si) == -8 && ADL2_Overdrive6_StateInfo_Get(ctx, 0, 9, &si) == -3, "OD6 StateInfo types");
    }
    CHECK(ADL2_Overdrive6_Capabilities_Get(ctx, 0, NULL) == -9 && ADL2_Overdrive6_StateInfo_Get(ctx, 0, 1, NULL) == -9, "OD6 NULL");
    ADLOD6CurrentStatus cs;
    r = ADL2_Overdrive6_CurrentStatus_Get(ctx, 0, &cs);
    CHECK(r == 0 || r == -8, "Overdrive6_CurrentStatus_Get %d", r);
    if (!r) CHECK(cs.iEngineClock > 0 && cs.iActivityPercent >= 0 && cs.iActivityPercent <= 100 && (cs.iCurrentPerformanceLevel == 0 || cs.iCurrentPerformanceLevel == 1), "OD6 status");
    ADLDisplayTarget tg; memset(&tg, 0, sizeof tg);
    int sls = 5;
    CHECK(ADL2_Display_SLSMapIndex_Get(ctx, 0, 1, &tg, &sls) == 0 && sls == -1, "SLSMapIndex_Get: no SLS group (%d)", sls);
    CHECK(ADL2_Display_SLSMapIndex_Get(ctx, -1, 1, &tg, &sls) == -5 && ADL2_Display_SLSMapIndex_Get(ctx, 0, 0, &tg, &sls) == -3
          && ADL2_Display_SLSMapIndex_Get(ctx, 0, 1, &tg, NULL) == -9, "SLSMapIndex_Get errors");
    int napps = -1; void *apps = (void *)1;
    CHECK(ADL2_ApplicationProfiles_HitListsX3_Get(ctx, 0, &napps, &apps) == 0 && napps == 0 && !apps, "HitListsX3_Get: empty");
    CHECK(ADL2_ApplicationProfiles_HitListsX3_Get(ctx, 9, &napps, &apps) == -3 && ADL2_ApplicationProfiles_HitListsX3_Get(ctx, 0, NULL, &apps) == -9, "HitListsX3_Get errors");
}

static void adl(void)
{
    int fails0 = fails;
    HMODULE h = LoadLibraryA("atiadlxx.dll");
    if (!vk_amd.found) { printf("ADL: no AMD GPU (atiadlxx %s)\n", h ? "loaded" : "absent"); return; }
    CHECK(h != NULL, "atiadlxx.dll with an AMD GPU: %lu", GetLastError());
    if (!h) return;
    CHECK(LoadLibraryA("atiadlxy.dll") != NULL, "atiadlxy.dll");
#define F(t, n) __typeof__(t) n = (__typeof__(t))GetProcAddress(h, #n); CHECK(n != NULL, #n)
    F(int (__cdecl *)(adl_malloc_t, int), ADL_Main_Control_Create);
    F(int (__cdecl *)(void), ADL_Main_Control_Destroy);
    F(int (__cdecl *)(adl_malloc_t, int, void **), ADL2_Main_Control_Create);
    F(int (__cdecl *)(void *), ADL2_Main_Control_Destroy);
    F(int (__cdecl *)(int *), ADL_Adapter_NumberOfAdapters_Get);
    F(int (__cdecl *)(void *, int *), ADL2_Adapter_NumberOfAdapters_Get);
    F(int (__cdecl *)(AdapterInfo *, int), ADL_Adapter_AdapterInfo_Get);
    F(int (__cdecl *)(void *, AdapterInfo **), ADL2_Adapter_AdapterInfoX2_Get);
    F(int (__cdecl *)(void *, ADLVersionsInfoX2 *), ADL2_Graphics_VersionsX2_Get);
    F(int (__cdecl *)(void *, int, ADLGraphicCoreInfo *), ADL2_Adapter_Graphic_Core_Info_Get);
    F(int (__cdecl *)(int, ADLMemoryInfo *), ADL_Adapter_MemoryInfo_Get);
    F(int (__cdecl *)(int, int *, ADLDisplayInfo **, int), ADL_Display_DisplayInfo_Get);
    F(int (__cdecl *)(void *, int, int *, int *, int *), ADL2_Overdrive_Caps);
    F(int (__cdecl *)(int, int *, int *), ADL_Adapter_ASICFamilyType_Get);
    F(int (__cdecl *)(void *, int, int, int *), ADL2_OverdriveN_Temperature_Get);
    F(int (__cdecl *)(void *, int, int *), ADL2_Overdrive8_Current_Setting_Get);   /* one of the not-supported functions */
    F(int (__cdecl *)(void *, int, int *), ADL2_Adapter_Active_Get);
    F(int (__cdecl *)(int, int *, int *), ADL_Adapter_ObservedClockInfo_Get);
    F(int (__cdecl *)(int *), ADL_Graphics_Platform_Get);
    F(int (__cdecl *)(void *, int, int, int *), ADL2_Display_DDCInfo2_Get);
    F(int (__cdecl *)(int, int *, void **, int *, void **, int), ADL_Display_DisplayMapConfig_Get);
    F(int (__cdecl *)(void *, int, int *), ADL2_Overdrive5_CurrentActivity_Get);
#undef F
    if (fails != fails0) return;
    int n = -1;
    CHECK(ADL_Adapter_NumberOfAdapters_Get(&n) == -2, "before ADL_Main_Control_Create: ADL_ERR_NOT_INIT");
    CHECK(ADL_Main_Control_Create(NULL, 1) == -11, "ADL_Main_Control_Create(NULL callback)");
    CHECK(ADL_Main_Control_Create(adl_alloc, 1) == 0, "ADL_Main_Control_Create");
    /* bug: ADL_OK_WARNING; callers testing != ADL_OK then destroyed the context the first caller still used */
    CHECK(ADL_Main_Control_Create(adl_alloc, 1) == 0, "ADL_Main_Control_Create again: ADL_OK");
    CHECK(ADL_Adapter_NumberOfAdapters_Get(&n) == 0 && n >= 1, "adapters: %d", n);
    CHECK(ADL_Adapter_NumberOfAdapters_Get(NULL) == -9, "NumberOfAdapters(NULL)");
    if (n < 1 || n > 64) return;
    AdapterInfo *ai = calloc((size_t)n, sizeof *ai);
    CHECK(ADL_Adapter_AdapterInfo_Get(ai, (int)sizeof *ai * n - 1) == -4, "AdapterInfo_Get(small)");
    CHECK(ADL_Adapter_AdapterInfo_Get(NULL, (int)sizeof *ai * n) == -9, "AdapterInfo_Get(NULL)");
    CHECK(ADL_Adapter_AdapterInfo_Get(ai, (int)sizeof *ai * n) == 0, "AdapterInfo_Get");
    for (int i = 0; i < n; i++) {
        printf("ADL adapter %d: \"%s\" %s vendor %d bus %d pnp %s udid %s\n", ai[i].iAdapterIndex, ai[i].strAdapterName, ai[i].strDisplayName, ai[i].iVendorID,
               ai[i].iBusNumber, ai[i].strPNPString, ai[i].strUDID);
        CHECK(ai[i].iSize == (int)sizeof *ai && ai[i].iAdapterIndex == i && ai[i].iVendorID == 1002 && ai[i].iPresent == 1, "adapter %d", i);
        CHECK(!strncmp(ai[i].strPNPString, "PCI\\VEN_1002&DEV_", 17) && !strncmp(ai[i].strUDID, "PCI_VEN_1002", 12), "PNP %s", ai[i].strPNPString);
    }
    CHECK(!strcmp(ai[0].strAdapterName, vk_amd.name), "adapter name %s", ai[0].strAdapterName);
    /* bug: SUBSYS_ had the subsystem vendor first; Windows writes SUBSYS_<device><vendor> (the host's sysfs, Z:) */
    for (int c = 0; c < 16; c++) {
        char p[96]; unsigned ven = 0, dev = 0, sv = 0, sd = 0; FILE *f;
#define RD(name, var) snprintf(p, sizeof p, "Z:\\sys\\class\\drm\\card%d\\device\\" name, c); if ((f = fopen(p, "r"))) { if (fscanf(f, "%x", &var) != 1) var = 0; fclose(f); }
        RD("vendor", ven) RD("device", dev) RD("subsystem_vendor", sv) RD("subsystem_device", sd)
#undef RD
        if (ven != 0x1002 || dev != vk_amd.device) continue;
        char want[64];
        snprintf(want, sizeof want, "PCI\\VEN_1002&DEV_%04X&SUBSYS_%04X%04X&", dev, sd, sv);
        CHECK(!strncmp(ai[0].strPNPString, want, strlen(want)), "PNP %s, expected %s...", ai[0].strPNPString, want);
        printf("ADL PNP checked against card%d\n", c);
        break;
    }
    free(ai);
    ADLMemoryInfo mi;
    CHECK(ADL_Adapter_MemoryInfo_Get(0, &mi) == 0 && mi.iMemorySize > 0, "MemoryInfo_Get");
    printf("ADL memory: %lld MiB %s %lld MB/s\n", mi.iMemorySize >> 20, mi.strMemoryType, mi.iMemoryBandwidth);
    CHECK(ADL_Adapter_MemoryInfo_Get(n, &mi) == -5, "MemoryInfo_Get(bad index)");
    CHECK(ADL_Adapter_MemoryInfo_Get(0, NULL) == -9, "MemoryInfo_Get(NULL)");
    int type = 0, valid = 0;
    CHECK(ADL_Adapter_ASICFamilyType_Get(0, &type, &valid) == 0 && (type & 3) && valid == 0xAF, "ASICFamilyType %x %x", type, valid);
    int nd = -1; ADLDisplayInfo *di = NULL;
    CHECK(ADL_Display_DisplayInfo_Get(0, NULL, &di, 0) == -9, "DisplayInfo_Get(NULL)");
    CHECK(ADL_Display_DisplayInfo_Get(n + 5, &nd, &di, 0) == -5, "DisplayInfo_Get(bad index)");
    CHECK(ADL_Display_DisplayInfo_Get(-1, &nd, &di, 0) == 0 && nd >= 0, "DisplayInfo_Get(all)");
    for (int i = 0; i < nd; i++) printf("ADL display %d: \"%s\" by %s, adapter %d, value %x\n", i, di[i].strDisplayName, di[i].strDisplayManufacturerName, di[i].displayID.iDisplayLogicalAdapterIndex, di[i].iDisplayInfoValue);
    free(di);
    /* ADL2 with its own context; NULL is ADL 1's */
    void *ctx = NULL;
    CHECK(ADL2_Main_Control_Create(adl_alloc, 1, &ctx) == 0 && ctx, "ADL2_Main_Control_Create");
    int n2 = -1;
    CHECK(ADL2_Adapter_NumberOfAdapters_Get(ctx, &n2) == 0 && n2 == n, "ADL2 adapters %d", n2);
    CHECK(ADL2_Adapter_NumberOfAdapters_Get(NULL, &n2) == 0 && n2 == n, "ADL2 with the ADL 1 context");
    CHECK(ADL2_Adapter_NumberOfAdapters_Get((void *)&n2, &n2) == -3, "ADL2 with a bogus context");
    AdapterInfo *ax = NULL;
    CHECK(ADL2_Adapter_AdapterInfoX2_Get(ctx, &ax) == 0 && ax && ax[0].iVendorID == 1002, "AdapterInfoX2_Get");
    free(ax);
    ADLVersionsInfoX2 vx;
    CHECK(ADL2_Graphics_VersionsX2_Get(ctx, &vx) == 0 && !strncmp(vx.strDriverVer, "99.", 3) && !strcmp(vx.strCrimsonVersion, "99.10.2"), "VersionsX2_Get");
    CHECK(ADL2_Graphics_VersionsX2_Get(ctx, NULL) == -9, "VersionsX2_Get(NULL)");
    ADLGraphicCoreInfo gc;
    int r = ADL2_Adapter_Graphic_Core_Info_Get(ctx, 0, &gc);
    CHECK(r == 0 || r == -8, "Graphic_Core_Info_Get %d", r);
    if (!r) { printf("ADL core: gen %d, %d CUs, %d ROPs\n", gc.iGCGen, gc.iNumCUs, gc.iNumROPs); CHECK(gc.iGCGen >= 2 && gc.iNumCUs > 0, "core info"); }
    int sup = 9, en = 9, ver = 9;
    CHECK(ADL2_Overdrive_Caps(ctx, 0, &sup, &en, &ver) == -8 && !sup && !en && !ver, "Overdrive_Caps");
    int t = 0;
    r = ADL2_OverdriveN_Temperature_Get(ctx, 0, 1, &t);
    CHECK(r == 0 || r == -8, "OverdriveN_Temperature_Get %d", r);
    if (!r) { printf("ADL temperature: %d m°C\n", t); CHECK(t > 0 && t < 150000, "temperature %d", t); }
    CHECK(ADL2_OverdriveN_Temperature_Get(ctx, 0, 1, NULL) == -9, "Temperature_Get(NULL)");
    CHECK(ADL2_Overdrive8_Current_Setting_Get(ctx, 0, &t) == -8, "a not-supported function");
    int act = -1;
    CHECK(ADL2_Adapter_Active_Get(ctx, 0, &act) == 0 && act == 1, "Active_Get");
    CHECK(ADL2_Adapter_Active_Get(ctx, n, &act) == -5, "Active_Get(bad index)");
    int core = 0, memclk = 0;
    CHECK(ADL_Adapter_ObservedClockInfo_Get(0, &core, &memclk) == 0 && core > 0 && memclk > 0, "ObservedClockInfo %d/%d", core, memclk);
    CHECK(ADL_Adapter_ObservedClockInfo_Get(0, NULL, &memclk) == -9, "ObservedClockInfo(NULL)");
    int plat = -5;
    CHECK(ADL_Graphics_Platform_Get(&plat) == 0 && (plat == 0 || plat == 1), "Platform_Get %d", plat);
    int ddc[104];   /* ADLDDCInfo2: 416 bytes */
    memset(ddc, 0xCC, sizeof ddc);
    if (nd > 0) {
        CHECK(ADL2_Display_DDCInfo2_Get(ctx, 0, 0, ddc) == 0 && ddc[0] == 416 && ddc[1] == 1, "DDCInfo2_Get size %d", ddc[0]);
        CHECK(ADL2_Display_DDCInfo2_Get(ctx, 0, nd, ddc) == -7, "DDCInfo2_Get(bad display)");
        int nm = -1, nt = -1; void *maps = NULL, *targets = NULL;
        CHECK(ADL_Display_DisplayMapConfig_Get(-1, &nm, &maps, &nt, &targets, 0) == 0 && nm == nd && nt == nd && maps && targets, "DisplayMapConfig_Get %d %d", nm, nt);
        free(maps); free(targets);
    }
    CHECK(ADL2_Display_DDCInfo2_Get(ctx, 0, 0, NULL) == -9, "DDCInfo2_Get(NULL)");
    int pm[10];
    r = ADL2_Overdrive5_CurrentActivity_Get(ctx, 0, pm);
    CHECK(r == 0 || r == -8, "CurrentActivity_Get %d", r);
    if (!r) { printf("ADL activity: %d%%, %d MHz\n", pm[4], pm[1] / 100); CHECK(pm[0] == 40 && pm[4] >= 0 && pm[4] <= 100 && pm[1] > 0, "activity"); }
    adl_more(h, ctx, n, nd);
    CHECK(ADL2_Main_Control_Destroy(ctx) == 0, "ADL2_Main_Control_Destroy");
    CHECK(ADL2_Main_Control_Destroy(ctx) == -3, "ADL2_Main_Control_Destroy twice");
    CHECK(ADL_Main_Control_Destroy() == 0, "ADL_Main_Control_Destroy");
    CHECK(ADL_Adapter_NumberOfAdapters_Get(&n) == -2, "after ADL_Main_Control_Destroy: ADL_ERR_NOT_INIT");
}

/* ---- amdxc64 */
typedef struct IAmdExt IAmdExt;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAmdExt *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IAmdExt *);
    ULONG (STDMETHODCALLTYPE *Release)(IAmdExt *);
    HRESULT (STDMETHODCALLTYPE *Method3)(IAmdExt *, void *, ...);   /* UpdateFfxApiProvider / QueryInterface2 */
} IAmdExtVtbl;
struct IAmdExt { const IAmdExtVtbl *lpVtbl; };
static const GUID IID_IAmdExtFfxApi = { 0xb58d6601, 0x7401, 0x4234, { 0x81, 0x80, 0x6f, 0xeb, 0xfc, 0x0e, 0x48, 0x4c } };
static const GUID IID_IAmdExtAntiLagApi = { 0x44085fbe, 0xe839, 0x40c5, { 0xbf, 0x38, 0x0e, 0xbc, 0x5a, 0xb4, 0xd0, 0xa6 } };
static const GUID IID_IAmdExtD3DFactory = { 0x014937ec, 0x9288, 0x446f, { 0xa9, 0xac, 0xd7, 0x5a, 0x8e, 0x3a, 0x98, 0x4f } };
static const GUID IID_IAmdExtD3DShaderIntrinsics = { 0xba019d53, 0xccab, 0x4cbd, { 0xb5, 0x6a, 0x72, 0x30, 0xed, 0x43, 0x30, 0xad } };
/* a D3D12 device as VKD3D-Proton's: ID3D12DeviceExt3::SupportsAGSExtension (slot 16) answers WMMA_FP8 (100) */
static const GUID IID_ID3D12DeviceExt3_ = { 0x3aefa75c, 0xc9f3, 0x4b7f, { 0xa1, 0x80, 0x5d, 0xf6, 0x95, 0xd0, 0x83, 0xbf } };
static BOOL fk_fp8;
static BOOL STDMETHODCALLTYPE fk_supports(IUnknown *o, UINT e) { (void)o; return e == 100 && fk_fp8; }
static void *fk_ext3_vt[18], *fk_d12_vt[3];
static struct { void **vt; } fk_ext3 = { fk_ext3_vt }, fk_d12 = { fk_d12_vt };
static HRESULT STDMETHODCALLTYPE fk_d12_qi(IUnknown *o, REFIID iid, void **out)
{
    (void)o;
    *out = IsEqualGUID(iid, &IID_ID3D12DeviceExt3_) ? (void *)&fk_ext3 : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static void amdxc(void)
{
#ifdef _WIN64
    HMODULE h = LoadLibraryA("amdxc64.dll");
    CHECK(!h == !vk_amd.found, "amdxc64.dll %s with%s an AMD GPU", h ? "loaded" : "missing", vk_amd.found ? "" : "out");
    if (!h) return;
    typedef HRESULT (__cdecl *create_t)(IUnknown *, REFIID, void **);
    create_t create = (create_t)GetProcAddress(h, "AmdExtD3DCreateInterface");
    CHECK(create != NULL, "AmdExtD3DCreateInterface");
    if (!create) return;
    IAmdExt *o = (IAmdExt *)1;
    CHECK(create(NULL, &IID_IAmdExtFfxApi, NULL) == E_POINTER, "NULL out");
    CHECK(create(NULL, &IID_IUnknown, (void **)&o) == E_NOINTERFACE && !o, "unknown interface");
    CHECK(create(NULL, &IID_IAmdExtAntiLagApi, (void **)&o) == E_INVALIDARG && !o, "Anti-Lag without a device");
    typedef HRESULT (STDMETHODCALLTYPE *update_t)(IAmdExt *, void *, UINT);
    CHECK(create(NULL, &IID_IAmdExtFfxApi, (void **)&o) == S_OK && o, "IAmdExtFfxApi");
    int data[4] = { 0 };
    if (o) {
        /* no FSR4_UPGRADE: the game keeps its own FSR */
        CHECK(((update_t)o->lpVtbl->Method3)(o, data, sizeof data) == E_NOINTERFACE, "UpdateFfxApiProvider without FSR4_UPGRADE");
        CHECK(o->lpVtbl->Release(o) == 0, "FfxApi Release");
    }
    /* FSR4_UPGRADE=1 replaces the game's FSR only on a device that runs FSR 4 (VKD3D-Proton's WMMA FP8); bug: it was
     * installed on any AMD GPU, and the game then failed. amdxcffx64.dll is the test's (UpdateFfxApiProvider: 0x123). */
    CHECK(LoadLibraryA("amdlibs\\ffx\\amdxcffx64.dll") != NULL, "test amdxcffx64.dll");
    fk_ext3_vt[0] = (void *)fk_none_qi; fk_ext3_vt[1] = (void *)fk_addref; fk_ext3_vt[2] = (void *)fk_release; fk_ext3_vt[16] = (void *)fk_supports;
    fk_d12_vt[0] = (void *)fk_d12_qi; fk_d12_vt[1] = (void *)fk_addref; fk_d12_vt[2] = (void *)fk_release;
    SetEnvironmentVariableA("FSR4_UPGRADE", "1");
    for (int fp8 = 0; fp8 < 2; fp8++) {
        fk_fp8 = fp8;
        o = NULL;
        CHECK(create((IUnknown *)&fk_d12, &IID_IAmdExtFfxApi, (void **)&o) == S_OK && o, "IAmdExtFfxApi on a device");
        if (!o) continue;
        HRESULT hr = ((update_t)o->lpVtbl->Method3)(o, data, sizeof data);
        CHECK(hr == (fp8 ? 0x123 : E_NOINTERFACE), "FSR4_UPGRADE, WMMA FP8 %d: %#lx", fp8, (unsigned long)hr);
        if (fp8) CHECK(((update_t)o->lpVtbl->Method3)(o, NULL, 0) == E_INVALIDARG, "UpdateFfxApiProvider(NULL)");
        o->lpVtbl->Release(o);
    }
    CHECK(create(NULL, &IID_IAmdExtFfxApi, (void **)&o) == S_OK && o, "IAmdExtFfxApi without a device");
    if (o) { CHECK(((update_t)o->lpVtbl->Method3)(o, data, sizeof data) == E_NOINTERFACE, "FSR4_UPGRADE without a device"); o->lpVtbl->Release(o); }
    SetEnvironmentVariableA("FSR4_UPGRADE", NULL);
    /* the driver's factory and its shader intrinsics: every method returns an HRESULT (bug: void methods left EAX
     * as it was, which read as success: "every opcode supported") */
    IAmdExt *f = NULL, *si = NULL;
    CHECK(create(NULL, &IID_IAmdExtD3DFactory, (void **)&f) == S_OK && f, "IAmdExtD3DFactory");
    if (f) {
        typedef HRESULT (STDMETHODCALLTYPE *ci_t)(IAmdExt *, IUnknown *, REFIID, void **);
        ci_t ci = (ci_t)f->lpVtbl->Method3;
        CHECK(ci(f, (IUnknown *)&fk_d12, &IID_IAmdExtD3DShaderIntrinsics, (void **)&si) == S_OK && si, "IAmdExtD3DShaderIntrinsics");
        if (si) {
            void **vt = *(void ***)si;
            unsigned info[8];
            memset(info, 0xCC, sizeof info);
            CHECK(((HRESULT (STDMETHODCALLTYPE *)(IAmdExt *, void *))vt[3])(si, info) == E_NOTIMPL, "GetInfo");
            for (UINT op = 1; op <= 0x22; op++)
                CHECK(((HRESULT (STDMETHODCALLTYPE *)(IAmdExt *, UINT))vt[4])(si, op) == E_NOTIMPL, "CheckSupport(%#x)", op);
            CHECK(((HRESULT (STDMETHODCALLTYPE *)(IAmdExt *))vt[5])(si) == E_NOTIMPL, "Enable");
            IAmdExt *again = NULL;
            CHECK(si->lpVtbl->QueryInterface(si, &IID_IAmdExtD3DShaderIntrinsics, (void **)&again) == S_OK && again == si, "intrinsics QueryInterface");
            if (again) again->lpVtbl->Release(again);
            CHECK(si->lpVtbl->Release(si) == 0, "intrinsics Release");
        }
        CHECK(ci(f, NULL, &IID_IAmdExtFfxApi, (void **)&si) == E_NOINTERFACE && !si, "factory: unknown interface");
        CHECK(ci(f, NULL, &IID_IAmdExtD3DShaderIntrinsics, NULL) == E_POINTER, "factory: NULL out");
    }
    HMODULE (__cdecl *dxc)(void) = (HMODULE (__cdecl *)(void))GetProcAddress(h, "AmdGetDxcModuleHandle");
    CHECK(dxc && dxc() == GetModuleHandleA(NULL), "AmdGetDxcModuleHandle");
#endif
}

static int spawn(const char *args, int hide)
{
    char self[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", self, args);
    if (hide) SetEnvironmentVariableA("PROTON_HIDE_AMD_GPU", "1");
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    fflush(stdout);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    if (hide) SetEnvironmentVariableA("PROTON_HIDE_AMD_GPU", NULL);
    CHECK(ok, "CreateProcess %s: %lu", cmd, GetLastError());
    if (!ok) return 1;
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(code == 0, "child %s%s: %lu failures", args, hide ? " (hidden GPU)" : "", code);
    return (int)code;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "noadl")) return LoadLibraryA("atiadlxx.dll") ? 0 : (int)GetLastError();
    /* TITANIA_DLLOVERRIDES=amd_ags_x64=n,atiadlxx=n (run_tests.sh): the game's AGS loads, ADL does not exist */
    if (argc >= 2 && !strcmp(argv[1], "native")) {
        HMODULE h = LoadLibraryA("amdlibs\\541\\" AGS_NAME);
        ags_init_t init = h ? (ags_init_t)GetProcAddress(h, "agsInit") : NULL;
        void *ctx = NULL;
        CHECK(init && init(&ctx, NULL, NULL) == 999, "the game's own AGS with amd_ags=n");
        CHECK(!LoadLibraryA("atiadlxx.dll") && GetLastError() == ERROR_MOD_NOT_FOUND, "atiadlxx=n: %lu", GetLastError());
        printf(fails ? "AMDLIBS NATIVE FAILED\n" : "AMDLIBS NATIVE OK\n");
        return fails != 0;
    }
    /* TITANIA_DLLOVERRIDES=amd_ags_x64=b (run_tests.sh): still the game's AGS version (bug: =b skipped the file search,
     * so a 5.2 game got the 5.4.1 layouts and the module was named after system32) */
    if (argc >= 2 && !strcmp(argv[1], "builtin")) {
        char full[MAX_PATH], got[MAX_PATH] = "";
        GetFullPathNameA("amdlibs\\521\\" AGS_NAME, MAX_PATH, full, NULL);
        HMODULE h = LoadLibraryA(full);
        ags_version_t ver = h ? (ags_version_t)GetProcAddress(h, "agsGetVersionNumber") : NULL;
        ags_init_t init = h ? (ags_init_t)GetProcAddress(h, "agsInit") : NULL;
        CHECK(ver && ver() == AGS_MAKE_VERSION(5, 2, 1), "agsGetVersionNumber with =b: %x", ver ? ver() : 0);
        CHECK(h && GetModuleFileNameA(h, got, MAX_PATH) && !_stricmp(got, full), "GetModuleFileName with =b: %s", got);
        GPUInfo5 gi; void *ctx = NULL;
        memset(&gi, 0, sizeof gi);
        int r = init ? init(&ctx, NULL, &gi) : -1;
        CHECK(r != 999, "the game's own AGS ran with =b");
        if (!r) { CHECK(gi.agsVersionMajor == 5 && gi.agsVersionMinor == 2 && gi.agsVersionPatch == 1, "agsInit version %d.%d.%d", gi.agsVersionMajor, gi.agsVersionMinor, gi.agsVersionPatch); ((ags_deinit_t)GetProcAddress(h, "agsDeInit"))(ctx); }
        else CHECK(r == 4 /* 5.2: AGS_ERROR_MISSING_DLL, not 5.4.1's NO_AMD_DRIVER_INSTALLED */, "agsInit without AMD GPU: %d", r);
        printf(fails ? "AMDLIBS BUILTIN FAILED\n" : "AMDLIBS BUILTIN OK\n");
        return fails != 0;
    }
    vulkan_gpus();
    if (argc >= 8 && !strcmp(argv[1], "child"))
        return child(argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), atoi(argv[6]), atoi(argv[7]));
    int dx11 = LoadLibraryA("d3d11.dll") != NULL && LoadLibraryA("dxgi.dll") != NULL;
    int dx12 = LoadLibraryA("d3d12.dll") != NULL;
    printf("AMD GPU: %s; D3D11 %d, D3D12 %d\n", vk_amd.found ? vk_amd.name : "none", dx11, dx12);
    static const struct { const char *dir; int ma, mi, pa; } vers[] = {
        { "320", 3, 2, 0 }, { "403", 4, 0, 3 }, { "505", 5, 0, 5 }, { "511", 5, 1, 1 }, { "521", 5, 2, 1 }, { "530", 5, 3, 0 },
        { "540", 5, 4, 0 }, { "541", 5, 4, 1 }, { "542", 5, 4, 2 }, { "600", 6, 0, 0 }, { "620", 6, 2, 0 }, { "630", 6, 3, 0 },
        { "proton", 5, 4, 1 },
    };
    for (size_t i = 0; i < sizeof vers / sizeof *vers; i++) {
        char a[256];
        snprintf(a, sizeof a, "amdlibs\\%s %d %d %d %d %d", vers[i].dir, vers[i].ma, vers[i].mi, vers[i].pa, dx11, dx12);
        spawn(a, 0);
        /* without an AMD GPU: the codes before and after 5.4.1 inserted AGS_NO_AMD_DRIVER_INSTALLED */
        if (!strcmp(vers[i].dir, "403") || !strcmp(vers[i].dir, "540") || !strcmp(vers[i].dir, "541") || !strcmp(vers[i].dir, "630")) spawn(a, 1);
    }
    /* a game's AGS DLL without a version resource (4.0.3) has none: bug: version.dll synthesised Titania's block
     * because the name is a builtin's */
    {
        HMODULE ver = LoadLibraryA("version.dll");
        DWORD (WINAPI *size)(const char *, DWORD *) = ver ? (DWORD (WINAPI *)(const char *, DWORD *))GetProcAddress(ver, "GetFileVersionInfoSizeA") : NULL;
        DWORD dummy;
        CHECK(size, "GetFileVersionInfoSizeA");
        if (size) {
            SetLastError(0);
            /* it has no resource directory at all: ERROR_RESOURCE_DATA_NOT_FOUND, as for any file without resources on
             * Windows 10.0.26100 (golden p13.res.ver.size_text_file / size_dir: 0x714; 850f5f03) */
            CHECK(size("amdlibs\\403\\" AGS_NAME, &dummy) == 0 && GetLastError() == 1812, "4.0.3 DLL: no version resource (%lu)", GetLastError());
            CHECK(size("amdlibs\\541\\" AGS_NAME, &dummy) > 0, "5.4.1 DLL: its version resource");
        }
    }
    adl();
    amdxc();
    /* hidden GPU: no ADL either */
    if (vk_amd.found) {
        SetEnvironmentVariableA("PROTON_HIDE_AMD_GPU", "1");
        char self[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameA(NULL, self, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" noadl", self);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 60000);
            DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 126, "atiadlxx.dll with PROTON_HIDE_AMD_GPU: %lu", code);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        }
        SetEnvironmentVariableA("PROTON_HIDE_AMD_GPU", NULL);
    }
    printf(fails ? "AMDLIBS FAILED (%d)\n" : "AMDLIBS OK\n", fails);
    return fails != 0;
}
