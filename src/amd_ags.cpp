/*
 * amd_ags_x64.dll / amd_ags_x86.dll: AMD GPU Services (AGS).
 *
 * Games ship AMD's AGS DLL next to the program. AMD's copy talks to AMD's Windows driver (atiadlxx for the
 * GPU list, the D3D11 driver's AmdDxExtCreate11 and amdxc64's AmdExtD3DCreateInterface for the extensions)
 * and fails or crashes without it, so this builtin always stands in for it (src/loader.cpp, the forced
 * builtins; Proton does the same). The game's file still decides the interface: AGS is not binary
 * compatible between versions, even minor ones, and agsInit (4.x, 5.x) does not say which one the game was
 * built with, so the version comes from the game's amd_ags DLL (its version resource, else its export
 * names). agsInitialize (6.x) passes it. Supported: 4.0, 5.0-5.4.2, 6.0-6.3 (64-bit; AGS 4 and 5 also as the
 * 32-bit amd_ags_x86.dll, which AMD stopped shipping with 6.0); 3.x and unknown majors fail agsInit.
 *
 * What it reports
 *   - Every integrated or discrete GPU in DXGI's order (src/amd_gpu.cpp): name, IDs, VRAM from Vulkan; ASIC
 *     family, compute units, ROPs, clocks, memory bandwidth from the amdgpu kernel driver. The family is the
 *     real one (Proton reports pre-Polaris GPUs as Polaris), clamped to the newest the game's AGS knows.
 *   - The monitors (on the first GPU) with the HDR state DXGI reports; agsSetDisplayMode sets DXVK's global
 *     HDR colour space and metadata (IDXGIVkInteropFactory1), which its swap chains then use.
 *   - Without an AMD GPU (or with PROTON_HIDE_AMD_GPU / WINE_HIDE_AMD_GPU) what AMD's DLL returns there:
 *     AGS_NO_AMD_DRIVER_INSTALLED from 5.4.1 on, before that AGS_ERROR_MISSING_DLL (its atiadlxx load fails).
 *   - D3D11 devices from DXVK with the extensions DXVK backs (depth bounds, UAV overlap = barrier control,
 *     multi-draw indirect with and without count); before AGS 5.3 the calls name no device context and act on
 *     the immediate context of the device AGS created (5.1, 5.2) or was given (DX11_Init, 4.x and 5.0);
 *     D3D12 devices from VKD3D-Proton with the AGS shader intrinsics it implements (ID3D12DeviceExt3).
 *   - Everything else (Crossfire/AFR resources, breadcrumbs, clip rects, multi-view) fails with
 *     AGS_EXTENSION_NOT_SUPPORTED, as on a driver without the feature; compile-thread and shader-cache hints
 *     succeed (they change nothing a program can observe).
 * Return codes are numbered as the game's AGS version numbers them (5.4.1 inserted NO_AMD_DRIVER_INSTALLED).
 */
#include "amd_gpu.h"
#include "util/pe_view.h"
#include <algorithm>
#include <pthread.h>
#include <vector>

#ifdef __x86_64__
#define AGS_DLL "amd_ags_x64"
#else
#define AGS_DLL "amd_ags_x86"
#endif

bool tt_pe_file_version(const char *unix_path, uint32_t *ms, uint32_t *ls);   /* version.cpp */
bool tt_loader_replaced_native(const char *lname, char *out, size_t n);       /* loader.cpp */
using namespace amd_ifaces;

namespace {

#define AGS_MAKE_VERSION(a, b, c) ((unsigned)(a) << 22 | (unsigned)(b) << 12 | (unsigned)(c))
/* the interface generations (struct layouts and numbering) */
enum Ver { V403, V500, V511, V520, V530, V540, V541, V542, V600, V610, V630, VNONE };
struct VerInfo { unsigned lo, hi; int asic_max; };
const VerInfo vers[] = {
    { AGS_MAKE_VERSION(4, 0, 0), AGS_MAKE_VERSION(4, 0, 1023), 0 },
    { AGS_MAKE_VERSION(5, 0, 0), AGS_MAKE_VERSION(5, 0, 1023), 0 },
    { AGS_MAKE_VERSION(5, 1, 0), AGS_MAKE_VERSION(5, 1, 1023), 0 },
    { AGS_MAKE_VERSION(5, 2, 0), AGS_MAKE_VERSION(5, 2, 1023), 0 },
    { AGS_MAKE_VERSION(5, 3, 0), AGS_MAKE_VERSION(5, 3, 1023), 0 },
    { AGS_MAKE_VERSION(5, 4, 0), AGS_MAKE_VERSION(5, 4, 0), TT_ASIC_RDNA },
    { AGS_MAKE_VERSION(5, 4, 1), AGS_MAKE_VERSION(5, 4, 1), TT_ASIC_RDNA },
    { AGS_MAKE_VERSION(5, 4, 2), AGS_MAKE_VERSION(5, 1023, 1023), TT_ASIC_RDNA },
    { AGS_MAKE_VERSION(6, 0, 0), AGS_MAKE_VERSION(6, 0, 1023), TT_ASIC_RDNA2 },
    { AGS_MAKE_VERSION(6, 1, 0), AGS_MAKE_VERSION(6, 2, 1023), TT_ASIC_RDNA3 },
    { AGS_MAKE_VERSION(6, 3, 0), AGS_MAKE_VERSION(6, 3, 1023), TT_ASIC_RDNA4 },   /* a newer 6.x may change the layouts */
};
Ver ver_of(unsigned pub)
{
    for (int i = 0; i < VNONE; i++) if (pub >= vers[i].lo && pub <= vers[i].hi) return (Ver)i;
    return VNONE;
}

/* return codes by meaning; rc() numbers them for the version */
enum Rc { OK, FAILURE, INVALID_ARGS, OUT_OF_MEMORY, MISSING_DLL, LEGACY_DRIVER, NO_AMD_DRIVER, EXT_NOT_SUPPORTED, ADL_FAILURE, DX_FAILURE };
int rc(Ver v, Rc r)
{
    if (v == V403) {   /* SUCCESS, INVALID_ARGS, OUT_OF_MEMORY, ERROR_MISSING_DLL, ERROR_LEGACY_DRIVER, EXTENSION_NOT_SUPPORTED, ADL_FAILURE */
        static const int m[] = { 0, 6, 1, 2, 3, 4, 3, 5, 6, 6 };
        return m[r];
    }
    if (v <= V520) {   /* SUCCESS, FAILURE, INVALID_ARGS, OUT_OF_MEMORY, ERROR_MISSING_DLL, ERROR_LEGACY_DRIVER, EXTENSION_NOT_SUPPORTED, ADL_FAILURE */
        static const int m[] = { 0, 1, 2, 3, 4, 5, 4, 6, 7, 1 };
        return m[r];
    }
    if (v <= V540) {   /* ... ADL_FAILURE, DX_FAILURE */
        static const int m[] = { 0, 1, 2, 3, 4, 5, 4, 6, 7, 8 };
        return m[r];
    }
    return (int)r;     /* 5.4.1 on: NO_AMD_DRIVER_INSTALLED before EXTENSION_NOT_SUPPORTED */
}

/* ---- the structures, per generation (AMD's amd_ags.h of each release) */
struct AGSRect { int x, y, w, h; };
struct Display511 {
    char name[256], displayDeviceName[32];
    unsigned displayFlags;
    int maxResolutionX, maxResolutionY; float maxRefreshRate;
    AGSRect currentResolution, visibleResolution; float currentRefreshRate;
    int eyefinityGridCoordX, eyefinityGridCoordY;
    DOUBLE chroma[8], screenDiffuseReflectance, screenSpecularReflectance, minLuminance, maxLuminance, avgLuminance;
    int logicalDisplayIndex, adlAdapterIndex;
};
struct Display600 {
    char name[256], displayDeviceName[32];
    unsigned flags;   /* isPrimaryDisplay:1 HDR10:1 dolbyVision:1 freesync:1 freesyncHDR:1 eyefinity...:3 */
    int maxResolutionX, maxResolutionY; float maxRefreshRate;
    AGSRect currentResolution, visibleResolution; float currentRefreshRate;
    int eyefinityGridCoordX, eyefinityGridCoordY;
    DOUBLE chroma[8], screenDiffuseReflectance, screenSpecularReflectance, minLuminance, maxLuminance, avgLuminance;
    int logicalDisplayIndex, adlAdapterIndex, reserved;
};
struct Eyefinity { int enabled, gridWidth, gridHeight, resolutionX, resolutionY, bezelCompensated; };
struct Dev511 {   /* 5.0, 5.1 */
    int architectureVersion; const char *adapterString; int vendorId, deviceId, revisionId, numCUs, coreClock, memoryClock;
    float teraFlops; int isPrimaryDevice; LONGLONG localMemoryInBytes; int numDisplays; Display511 *displays;
    Eyefinity eyefinity; int adlAdapterIndex;
};
struct Dev520 {   /* 5.2, 5.3 */
    const char *adapterString; int architectureVersion; int vendorId, deviceId, revisionId, numCUs, numROPs, coreClock, memoryClock,
    memoryBandwidth; float teraFlops; int isPrimaryDevice; LONGLONG localMemoryInBytes; int numDisplays; Display511 *displays;
    Eyefinity eyefinity; int adlAdapterIndex;
};
struct Dev540 {   /* 5.4.0, 5.4.2 */
    const char *adapterString; int asicFamily, isAPU, vendorId, deviceId, revisionId, numCUs, numWGPs, numROPs, coreClock, memoryClock,
    memoryBandwidth; float teraFlops; int isPrimaryDevice; ULONGLONG localMemoryInBytes, sharedMemoryInBytes;
    int numDisplays; Display511 *displays; Eyefinity eyefinity; int adlAdapterIndex;
};
struct Dev541 {   /* 5.4.1: no sharedMemoryInBytes */
    const char *adapterString; int asicFamily, isAPU, vendorId, deviceId, revisionId, numCUs, numWGPs, numROPs, coreClock, memoryClock,
    memoryBandwidth; float teraFlops; int isPrimaryDevice; LONGLONG localMemoryInBytes;
    int numDisplays; Display511 *displays; Eyefinity eyefinity; int adlAdapterIndex;
};
struct Dev600 {   /* 6.0 - 6.3 */
    const char *adapterString; int asicFamily;
    unsigned flags;   /* isAPU:1 isPrimaryDevice:1 isExternal:1 */
    int vendorId, deviceId, revisionId, numCUs, numWGPs, numROPs, coreClock, memoryClock, memoryBandwidth;
    float teraFlops; ULONGLONG localMemoryInBytes, sharedMemoryInBytes;
    int numDisplays; Display600 *displays; Eyefinity eyefinity; int adlAdapterIndex, reserved;
};
struct GPUInfo403 {
    int major, minor, patch, architectureVersion; const char *adapterString; int deviceId, revisionId;
    const char *driverVersion, *radeonSoftwareVersion; int numCUs, coreClock, memoryClock; float teraFlops;
};
struct GPUInfo511 { int major, minor, patch, isWACKCompliant; const char *driverVersion, *radeonSoftwareVersion; int numDevices; void *devices; };
struct GPUInfo600 { const char *driverVersion, *radeonSoftwareVersion; int numDevices; void *devices; };

struct DX11Create { void *pAdapter; int DriverType; HMODULE Software; UINT Flags; const int *pFeatureLevels; UINT FeatureLevels; UINT SDKVersion; const void *pSwapChainDesc; };
struct DX11Ret511 { tt::IUnknown *pDevice; int FeatureLevel; tt::IUnknown *pImmediateContext, *pSwapChain; unsigned extensionsSupported; };
struct DX11Ret520 { tt::IUnknown *pDevice, *pImmediateContext, *pSwapChain; int FeatureLevel; unsigned extensionsSupported, crossfireGPUCount; void *breadcrumbBuffer; };
struct DX12Create { tt::IUnknown *pAdapter; GUID iid; int FeatureLevel; };
struct DX12Ext { const WCHAR *pAppName, *pEngineName; unsigned appVersion, engineVersion, uavSlot /* 5.4.0 on */; };
struct DX12Ret { tt::IUnknown *pDevice; unsigned extensionsSupported; };

/* the sizes and offsets AMD's headers give (x86_64 and i686 MinGW, checked against amd_ags.h of each release) */
#define AGS_LAYOUT(T, size64, size32) static_assert(sizeof(T) == (TT_64 ? size64 : size32), "AGS layout: " #T)
AGS_LAYOUT(Display511, 464, 464); AGS_LAYOUT(Display600, 472, 472);
AGS_LAYOUT(Dev511, 104, 88); AGS_LAYOUT(Dev520, 112, 96); AGS_LAYOUT(Dev540, 128, 112); AGS_LAYOUT(Dev541, 120, 104); AGS_LAYOUT(Dev600, 120, 112);
AGS_LAYOUT(GPUInfo403, 64, 52); AGS_LAYOUT(GPUInfo511, 48, 32); AGS_LAYOUT(GPUInfo600, 32, 16);
AGS_LAYOUT(DX11Ret511, 40, 20); AGS_LAYOUT(DX11Ret520, 48, 28); AGS_LAYOUT(DX12Ext, 32, 20); AGS_LAYOUT(DX12Ret, 16, 8);
static_assert(offsetof(Dev511, numDisplays) == (TT_64 ? 56 : 48) && offsetof(Dev520, numDisplays) == (TT_64 ? 64 : 56)
              && offsetof(Dev540, numDisplays) == (TT_64 ? 80 : 72) && offsetof(Dev541, numDisplays) == (TT_64 ? 72 : 64)
              && offsetof(Dev600, numDisplays) == (TT_64 ? 72 : 72), "AGS layout: numDisplays");
#undef AGS_LAYOUT

size_t dev_size(Ver v)
{
    switch (v) {
    case V500: case V511: return sizeof(Dev511);
    case V520: case V530: return sizeof(Dev520);
    case V540: case V542: return sizeof(Dev540);
    case V541: return sizeof(Dev541);
    case V600: case V610: case V630: return sizeof(Dev600);
    default: return sizeof(Dev511);   /* 4.0 keeps the 5.0 table internally (GPUInfo403 is filled from it) */
    }
}

}   // namespace

struct AGSContext {
    Ver ver;                    /* first: the entry thunks of the pre-5.3 D3D11 calls read it */
    unsigned pub;               /* the public version (AGS_MAKE_VERSION) */
    int ndev;
    void *devices;              /* ndev structs of dev_size(ver) */
    std::vector<void *> displays;
    unsigned dx11_ext;          /* DXVK's extensions of the last device (AGS 6 bit layout) */
    /* before 5.3 the extension calls name no device context: the immediate context of the device AGS created
     * (5.1, 5.2) or was given (agsDriverExtensionsDX11_Init, 4.x and 5.0); no reference held (the device owns it) */
    tt::IUnknown *dx11_dev, *dx11_ctx;
};
static_assert(offsetof(AGSContext, ver) == 0 && sizeof(Ver) == 4, "AGSContext::ver for the entry thunks");

namespace {

/* ---- which AGS the game ships */
bool has_export(const std::vector<uint8_t> &f, const char *want)
{
    tt_pe_view v{};
    uint32_t exp_rva = 0, exp_sz = 0;
    if (!want || !tt_pe_parse(f.data(), f.size(), &v) || !tt_pe_dir(&v, 0, &exp_rva, &exp_sz) || !exp_rva)
        return false;
    size_t ed = tt_pe_rva_to_off(&v, exp_rva, 40u);
    if (ed == TT_PE_NO_OFF) return false;
    uint32_t n = tt_pe_rd32(f.data() + ed + 24u);
    if (n > 4096u) n = 4096u;
    uint32_t names_rva = tt_pe_rd32(f.data() + ed + 32u);
    if (!n || !names_rva) return false;
    size_t names = tt_pe_rva_to_off(&v, names_rva, n * 4u);
    if (names == TT_PE_NO_OFF) return false;
    size_t l = strlen(want);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t nrva = tt_pe_rd32(f.data() + names + (size_t)i * 4u);
        size_t s = tt_pe_rva_to_off(&v, nrva, 1u);
        if (s == TT_PE_NO_OFF || l >= f.size() - s) continue;
        if (!memcmp(f.data() + s, want, l + 1)) return true;
    }
    return false;
}
/* the game's AGS: its file version, else its exports; 0 when there is no file (LoadLibrary of the bare name) */
unsigned game_version(void)
{
    char path[4096];
    if (!tt_loader_replaced_native(AGS_DLL, path, sizeof path)) return 0;
    uint32_t ms, ls;
    if (tt_pe_file_version(path, &ms, &ls)) return AGS_MAKE_VERSION(ms >> 16, ms & 0xFFFF, ls >> 16);
    std::vector<uint8_t> f;
    if (FILE *fp = fopen(path, "rbe")) {
        std::vector<uint8_t> buf(65536); size_t r;
        while ((r = fread(buf.data(), 1, buf.size(), fp)) > 0 && f.size() < (64u << 20)) f.insert(f.end(), buf.data(), buf.data() + r);
        fclose(fp);
    }
    /* releases without a version resource (an update of 5.4.1 shipped one): judge by the API */
    /* Proton's own amd_ags_x64.dll (in prefixes Proton made) serves every version and exports both entry points:
     * it says nothing about the game */
    if (has_export(f, "agsInitialize")) return has_export(f, "agsInit") ? 0 : AGS_MAKE_VERSION(6, 0, 0);
    if (has_export(f, "agsGetEyefinityConfigInfo")) return AGS_MAKE_VERSION(4, 0, 3);
    if (has_export(f, "agsDriverExtensionsDX11_Init")) return AGS_MAKE_VERSION(5, 0, 5);
    if (has_export(f, "agsDriverExtensionsDX12_Init")) return AGS_MAKE_VERSION(5, 1, 1);
    if (!has_export(f, "agsCheckDriverVersion")) return AGS_MAKE_VERSION(5, 2, 0);
    return AGS_MAKE_VERSION(5, 4, 1);
}

/* ---- the GPU table */
void fill_display(Ver v, void *out, const tt_gpu_display &d, int index, int adl)
{
    Display511 *s = (Display511 *)out;   /* the two layouts agree up to displayFlags/flags and from there on */
    snprintf(s->name, sizeof s->name, "%s", d.name);
    snprintf(s->displayDeviceName, sizeof s->displayDeviceName, "%s", d.gdi);
    s->displayFlags = (d.primary ? 1u : 0u) | (d.hdr10 ? 2u : 0u);   /* PRIMARY_DISPLAY, HDR10 (bit order of the 6.x bitfield too) */
    if (d.vrr && v >= V511) s->displayFlags |= 8u;                    /* FREESYNC (5.1 on; 6.x: freesync) */
    s->maxResolutionX = d.max_w; s->maxResolutionY = d.max_h; s->maxRefreshRate = d.max_hz;
    s->currentResolution = { d.x, d.y, d.w, d.h };
    s->visibleResolution = s->currentResolution;
    s->currentRefreshRate = d.hz;
    double c[8] = { d.red[0], d.red[1], d.green[0], d.green[1], d.blue[0], d.blue[1], d.white[0], d.white[1] };
    memcpy(s->chroma, c, sizeof c);
    s->minLuminance = d.min_lum; s->maxLuminance = d.max_lum; s->avgLuminance = d.max_full_frame_lum;
    s->logicalDisplayIndex = index;
    s->adlAdapterIndex = adl;
}
static_assert(offsetof(Display511, chroma) == offsetof(Display600, chroma), "AGS display layouts");

void fill_device(AGSContext *c, int i, const tt_gpu &g, bool primary, int adl_first)
{
    uint8_t *p = (uint8_t *)c->devices + dev_size(c->ver) * (size_t)i;
    bool amd = tt_gpu_is_amd(g);
    int family = amd ? (g.amdgpu ? g.asic_family : TT_ASIC_GCN4) : TT_ASIC_UNKNOWN;
    if (family > vers[c->ver].asic_max && vers[c->ver].asic_max) family = vers[c->ver].asic_max;
    int arch = amd ? 2 /* ArchitectureVersion_GCN */ : 0;
    int cu = amd ? g.num_cu : 0, wgp = amd ? g.num_wgp : 0, rops = amd ? g.num_rops : 0, core = amd ? g.core_mhz : 0, mem = amd ? g.mem_mhz : 0;
    int bw = amd ? g.mem_bandwidth : 0;
    float tf = amd ? g.tflops : 0;
    int adl = amd ? adl_first : -1;
    switch (c->ver) {
    case V403: case V500: case V511: {
        Dev511 *d = (Dev511 *)p;
        d->architectureVersion = arch; d->adapterString = g.name; d->vendorId = (int)g.vendor; d->deviceId = (int)g.device;
        d->revisionId = (int)g.revision; d->numCUs = cu; d->coreClock = core; d->memoryClock = mem; d->teraFlops = tf;
        d->isPrimaryDevice = primary; d->localMemoryInBytes = (long long)g.local_bytes; d->adlAdapterIndex = adl;
        break;
    }
    case V520: case V530: {
        Dev520 *d = (Dev520 *)p;
        d->adapterString = g.name; d->architectureVersion = arch; d->vendorId = (int)g.vendor; d->deviceId = (int)g.device;
        d->revisionId = (int)g.revision; d->numCUs = cu; d->numROPs = rops; d->coreClock = core; d->memoryClock = mem;
        d->memoryBandwidth = bw; d->teraFlops = tf; d->isPrimaryDevice = primary; d->localMemoryInBytes = (long long)g.local_bytes;
        d->adlAdapterIndex = adl;
        break;
    }
    case V540: case V542: {
        Dev540 *d = (Dev540 *)p;
        d->adapterString = g.name; d->asicFamily = family; d->isAPU = amd && g.integrated; d->vendorId = (int)g.vendor;
        d->deviceId = (int)g.device; d->revisionId = (int)g.revision; d->numCUs = cu; d->numWGPs = wgp; d->numROPs = rops;
        d->coreClock = core; d->memoryClock = mem; d->memoryBandwidth = bw; d->teraFlops = tf; d->isPrimaryDevice = primary;
        d->localMemoryInBytes = g.local_bytes; d->sharedMemoryInBytes = g.shared_bytes; d->adlAdapterIndex = adl;
        break;
    }
    case V541: {
        Dev541 *d = (Dev541 *)p;
        d->adapterString = g.name; d->asicFamily = family; d->isAPU = amd && g.integrated; d->vendorId = (int)g.vendor;
        d->deviceId = (int)g.device; d->revisionId = (int)g.revision; d->numCUs = cu; d->numWGPs = wgp; d->numROPs = rops;
        d->coreClock = core; d->memoryClock = mem; d->memoryBandwidth = bw; d->teraFlops = tf; d->isPrimaryDevice = primary;
        d->localMemoryInBytes = (long long)g.local_bytes; d->adlAdapterIndex = adl;
        break;
    }
    default: {
        Dev600 *d = (Dev600 *)p;
        d->adapterString = g.name; d->asicFamily = family;
        d->flags = (amd && g.integrated ? 1u : 0u) | (primary ? 2u : 0u);
        d->vendorId = (int)g.vendor; d->deviceId = (int)g.device; d->revisionId = (int)g.revision; d->numCUs = cu; d->numWGPs = wgp;
        d->numROPs = rops; d->coreClock = core; d->memoryClock = mem; d->memoryBandwidth = bw; d->teraFlops = tf;
        d->localMemoryInBytes = g.local_bytes; d->sharedMemoryInBytes = g.shared_bytes; d->adlAdapterIndex = adl;
        break;
    }
    }
}
/* numDisplays/displays of device i */
void set_displays(AGSContext *c, int i, int n, void *arr)
{
    uint8_t *p = (uint8_t *)c->devices + dev_size(c->ver) * (size_t)i;
    switch (c->ver) {
    case V403: case V500: case V511: ((Dev511 *)p)->numDisplays = n; ((Dev511 *)p)->displays = (Display511 *)arr; break;
    case V520: case V530: ((Dev520 *)p)->numDisplays = n; ((Dev520 *)p)->displays = (Display511 *)arr; break;
    case V540: case V542: ((Dev540 *)p)->numDisplays = n; ((Dev540 *)p)->displays = (Display511 *)arr; break;
    case V541: ((Dev541 *)p)->numDisplays = n; ((Dev541 *)p)->displays = (Display511 *)arr; break;
    default: ((Dev600 *)p)->numDisplays = n; ((Dev600 *)p)->displays = (Display600 *)arr; break;
    }
}

/* the interface version of a context; without one (a NULL context) the version the game's AGS last initialised
 * with (one AGS DLL per process), else the newest */
Ver ags_last_ver = V630;
pthread_mutex_t ags_ctx_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<AGSContext *> ags_live_ctxs;
bool ctx_valid(const AGSContext *c)
{
    if (!c) return false;
    tt::ScopedLock l(ags_ctx_lock);
    return std::find(ags_live_ctxs.begin(), ags_live_ctxs.end(), c) != ags_live_ctxs.end();
}
void ctx_register(AGSContext *c)
{
    tt::ScopedLock l(ags_ctx_lock);
    ags_live_ctxs.push_back(c);
}
bool ctx_unregister(AGSContext *c)
{
    if (!c) return false;
    tt::ScopedLock l(ags_ctx_lock);
    auto it = std::find(ags_live_ctxs.begin(), ags_live_ctxs.end(), c);
    if (it == ags_live_ctxs.end()) return false;
    ags_live_ctxs.erase(it);
    return true;
}
Ver vc(const AGSContext *c) { return ctx_valid(c) ? c->ver : ags_last_ver; }
bool safe_copy_cstr(const char *src, char *dst, size_t cap)
{
    if (!src || !cap) return false;
    for (size_t i = 0; i < cap - 1; i++) {
        if (!tt_mem_readable(src + i, 1)) return false;
        dst[i] = src[i];
        if (!dst[i]) return true;
    }
    dst[cap - 1] = 0;
    return true;
}

void destroy(AGSContext *c);

/* a new context for the version, or an AGS code (*err) */
AGSContext *create(Ver v, unsigned pub, int *err)
{
    ags_last_ver = v;
    const tt_gpu *g;
    int n = tt_gpu_list(&g);
    if (!tt_gpu_amd_count()) { *err = rc(v, NO_AMD_DRIVER); return nullptr; }
    AGSContext *c = new AGSContext();
    c->ver = v; c->pub = pub; c->ndev = n;
    c->devices = calloc((size_t)n, dev_size(v));
    if (!c->devices) { destroy(c); *err = rc(v, OUT_OF_MEMORY); return nullptr; }
    tt_gpu_display disp[16];
    int nd = tt_gpu_displays(disp, 16, v != V403);
    int adl = 0;   /* ADL adapter indices: the first AMD GPU has one per monitor (at least one), the others one */
    bool first_amd = true;
    for (int i = 0; i < n; i++) {
        fill_device(c, i, g[i], i == 0, adl);
        if (i == 0 && nd) {   /* Titania composites on one GPU: the first, which DXGI also lists first */
            size_t ds = v >= V600 ? sizeof(Display600) : sizeof(Display511);
            void *arr = calloc((size_t)nd, ds);
            if (!arr) { destroy(c); *err = rc(v, OUT_OF_MEMORY); return nullptr; }
            for (int k = 0; k < nd; k++) fill_display(v, (uint8_t *)arr + ds * (size_t)k, disp[k], k, adl + (tt_gpu_is_amd(g[i]) ? k : 0));
            c->displays.push_back(arr);
            set_displays(c, i, nd, arr);
        }
        if (tt_gpu_is_amd(g[i])) { adl += first_amd && i == 0 && nd ? nd : 1; first_amd = false; }
    }
    *err = 0;
    ctx_register(c);
    return c;
}
void destroy(AGSContext *c)
{
    for (void *p : c->displays) free(p);
    free(c->devices);
    delete c;
}

/* ---- D3D */
typedef HRESULT (WINAPI *d3d11_create_t)(void *, int, HMODULE, UINT, const int *, UINT, UINT, tt::IUnknown **, int *, tt::IUnknown **);
typedef HRESULT (WINAPI *d3d11_create_sc_t)(void *, int, HMODULE, UINT, const int *, UINT, UINT, const void *, tt::IUnknown **, tt::IUnknown **, int *, tt::IUnknown **);
typedef HRESULT (WINAPI *d3d12_create_t)(tt::IUnknown *, int, const GUID &, void **);
enum { D3D11_VK_EXT_MULTI_DRAW_INDIRECT, D3D11_VK_EXT_MULTI_DRAW_INDIRECT_COUNT, D3D11_VK_EXT_DEPTH_BOUNDS, D3D11_VK_EXT_BARRIER_CONTROL };
/* AGS 6 bitfield positions */
enum { X11_UAV_OVERLAP = 1 << 2, X11_DEPTH_BOUNDS = 1 << 3, X11_MDI = 1 << 4, X11_MDI_COUNT = 1 << 5,
       X11_MDI_DEFERRED = 1 << 13, X11_UAV_OVERLAP_DEFERRED = 1 << 14, X11_DEPTH_BOUNDS_DEFERRED = 1 << 15 };

/* the DXVK extensions of a device (AGS 6 bit layout) */
unsigned dx11_extensions(tt::IUnknown *dev)
{
    ID3D11VkExtDevice *ext = nullptr;
    if (dev->QueryInterface(IID_ID3D11VkExtDevice, (void **)&ext) < 0 || !ext) return 0;
    unsigned r = 0;
    if (ext->GetExtensionSupport(D3D11_VK_EXT_BARRIER_CONTROL)) r |= X11_UAV_OVERLAP | X11_UAV_OVERLAP_DEFERRED;
    if (ext->GetExtensionSupport(D3D11_VK_EXT_DEPTH_BOUNDS)) r |= X11_DEPTH_BOUNDS | X11_DEPTH_BOUNDS_DEFERRED;
    if (ext->GetExtensionSupport(D3D11_VK_EXT_MULTI_DRAW_INDIRECT)) r |= X11_MDI | X11_MDI_DEFERRED;
    if (ext->GetExtensionSupport(D3D11_VK_EXT_MULTI_DRAW_INDIRECT_COUNT)) r |= X11_MDI_COUNT;
    ext->Release();
    return r;
}
/* the AGS 4/5 enum numbering of the same bits; the deferred-context bits exist from 5.3 on (the calls before
 * act on the immediate context only) */
unsigned dx11_bits_v5(Ver v, unsigned x)
{
    unsigned r = x & (X11_UAV_OVERLAP | X11_DEPTH_BOUNDS | X11_MDI | X11_MDI_COUNT);
    if (v < V530) return r;
    if (x & X11_MDI_DEFERRED) r |= 1u << 21;
    if (x & X11_UAV_OVERLAP_DEFERRED) r |= 1u << 22;
    if (x & X11_DEPTH_BOUNDS_DEFERRED) r |= 1u << 23;
    return r;
}

ID3D11VkExtContext *ext_context(AGSContext *c, tt::IUnknown *dc)
{
    if (!c || !dc) return nullptr;
    ID3D11VkExtContext *e = nullptr;
    return dc->QueryInterface(IID_ID3D11VkExtContext, (void **)&e) >= 0 ? e : nullptr;
}

}   // namespace

/* ---- exports */
static CDECL int tt_agsGetVersionNumber(void)
{
    unsigned v = game_version();
    return (int)(v ? v : AGS_MAKE_VERSION(6, 3, 1));
}

static CDECL int tt_agsInit(AGSContext **context, const void *config, void *gpu_info)
{
    (void)config;   /* allocation callbacks: Titania's own memory, freed by agsDeInit */
    unsigned pub = game_version();
    if (!pub) pub = AGS_MAKE_VERSION(5, 4, 1);
    Ver v = ver_of(pub);
    if (v == VNONE || v >= V600) {   /* 3.x (other structures) or a 6.x DLL called through the 5.x entry point */
        TT_FIXME("agsInit: AGS %u.%u.%u is not supported\n", pub >> 22, pub >> 12 & 0x3FF, pub & 0xFFF);
        return 1;   /* AGS_FAILURE (AGS 3/5) */
    }
    if (!context || !tt_mem_writable(context, sizeof(*context))) return rc(v, INVALID_ARGS);
    if (gpu_info && !tt_mem_writable(gpu_info, v == V403 ? sizeof(GPUInfo403) : sizeof(GPUInfo511)))
        return rc(v, INVALID_ARGS);
    int err;
    AGSContext *c = create(v, pub, &err);
    *context = c;
    if (!c) return err;
    if (gpu_info && v == V403) {
        GPUInfo403 gi = {};
        /* the AMD GPU: AGS 4 describes one (bug: device 0, which is another vendor's dGPU beside an AMD iGPU) */
        const Dev511 *d = (const Dev511 *)c->devices;
        for (int i = 0; i < c->ndev; i++) if (((const Dev511 *)c->devices)[i].vendorId == 0x1002) { d = (const Dev511 *)c->devices + i; break; }
        gi.major = (int)(pub >> 22); gi.minor = (int)(pub >> 12 & 0x3FF); gi.patch = (int)(pub & 0xFFF);
        gi.architectureVersion = d->architectureVersion; gi.adapterString = d->adapterString; gi.deviceId = d->deviceId;
        gi.revisionId = d->revisionId; gi.driverVersion = tt_amd_driver_version; gi.radeonSoftwareVersion = tt_amd_software_version;
        gi.numCUs = d->numCUs; gi.coreClock = d->coreClock; gi.memoryClock = d->memoryClock; gi.teraFlops = d->teraFlops;
        memcpy(gpu_info, &gi, sizeof gi);
    } else if (gpu_info) {
        GPUInfo511 gi = {};
        gi.major = (int)(pub >> 22); gi.minor = (int)(pub >> 12 & 0x3FF); gi.patch = (int)(pub & 0xFFF);
        gi.driverVersion = tt_amd_driver_version; gi.radeonSoftwareVersion = tt_amd_software_version;
        gi.numDevices = c->ndev; gi.devices = c->devices;
        memcpy(gpu_info, &gi, sizeof gi);
    }
    return 0;
}

static CDECL int tt_agsDeInit(AGSContext *c)
{
    if (!c) return 0;
    if (!ctx_unregister(c)) return rc(ags_last_ver, INVALID_ARGS);
    destroy(c);
    return 0;
}

static void gpu_info_600(AGSContext *c, void *gpu_info)
{
    GPUInfo600 gi = {};
    gi.driverVersion = tt_amd_driver_version; gi.radeonSoftwareVersion = tt_amd_software_version;
    gi.numDevices = c->ndev; gi.devices = c->devices;
    memcpy(gpu_info, &gi, sizeof gi);
}
static CDECL int tt_agsInitialize(int ags_version, const void *config, AGSContext **context, void *gpu_info)
{
    (void)config;
    Ver v = ver_of((unsigned)ags_version);
    if (v < V600 || v == VNONE) {   /* "agsVersion must be AGS_CURRENT_VERSION"; a 6.4+ layout is unknown */
        if ((unsigned)ags_version > vers[V630].hi) TT_FIXME("agsInitialize: AGS %u.%u.%u is not supported\n", (unsigned)ags_version >> 22, (unsigned)ags_version >> 12 & 0x3FF, (unsigned)ags_version & 0xFFF);
        return rc(V630, INVALID_ARGS);
    }
    if (!context || !tt_mem_writable(context, sizeof(*context))) return rc(v, INVALID_ARGS);
    if (gpu_info && !tt_mem_writable(gpu_info, sizeof(GPUInfo600))) return rc(v, INVALID_ARGS);
    int err;
    AGSContext *c = create(v, (unsigned)ags_version, &err);
    *context = c;
    if (!c) return err;
    if (gpu_info) gpu_info_600(c, gpu_info);
    return 0;
}
static CDECL int tt_agsGetGPUInfo(AGSContext *c, void *gpu_info)
{
    if (!ctx_valid(c) || !gpu_info || c->ver < V600 || !tt_mem_writable(gpu_info, sizeof(GPUInfo600)))
        return rc(vc(c), INVALID_ARGS);
    gpu_info_600(c, gpu_info);
    return 0;
}

/* "X.Y.Z" against AGS_MAKE_VERSION(X, Y, Z) */
static CDECL int tt_agsCheckDriverVersion(const char *reported, unsigned required)
{
    enum { OK_, OLDER, UNDEFINED };
    char buf[64];
    unsigned a, b, c = 0;
    if (!safe_copy_cstr(reported, buf, sizeof buf) || sscanf(buf, "%u.%u.%u", &a, &b, &c) < 2) return UNDEFINED;
    return AGS_MAKE_VERSION(a, b, c) >= required ? OK_ : OLDER;
}

/* AGS 4 */
static CDECL int tt_agsGetTotalGPUCount(AGSContext *c, int *n)
{
    if (!ctx_valid(c) || !n || !tt_mem_writable(n, sizeof(*n))) return rc(vc(c), INVALID_ARGS);
    memcpy(n, &c->ndev, sizeof c->ndev);
    return 0;
}
static CDECL int tt_agsGetGPUMemorySize(AGSContext *c, int index, long long *size)
{
    if (!ctx_valid(c) || !size || index < 0 || index >= c->ndev || !tt_mem_writable(size, sizeof(*size)))
        return rc(vc(c), INVALID_ARGS);
    const tt_gpu *g; tt_gpu_list(&g);
    long long sz = (long long)g[index].local_bytes;
    memcpy(size, &sz, sizeof sz);
    return 0;
}
static CDECL int tt_agsGetEyefinityConfigInfo(AGSContext *c, int, void *, int *, void *)
{
    return rc(vc(c), ctx_valid(c) ? EXT_NOT_SUPPORTED : INVALID_ARGS);
}
static CDECL int tt_agsGetCrossfireGPUCount(AGSContext *c, int *n)
{
    if (!ctx_valid(c) || !n || !tt_mem_writable(n, sizeof(*n))) return rc(vc(c), INVALID_ARGS);
    int one = 1;   /* Crossfire off: one GPU renders */
    memcpy(n, &one, sizeof one);
    return 0;
}
static CDECL int tt_agsDriverExtensions_SetCrossfireMode(AGSContext *c, int) { return ctx_valid(c) ? 0 : rc(vc(nullptr), INVALID_ARGS); }

/* HDR: DXVK's global colour space and metadata for its swap chains */
static CDECL int tt_agsSetDisplayMode(AGSContext *c, int device, int display, const void *settings)
{
    if (!ctx_valid(c) || !settings || device < 0 || device >= c->ndev) return rc(vc(c), INVALID_ARGS);
    int nd = 0;
    uint8_t *p = (uint8_t *)c->devices + dev_size(c->ver) * (size_t)device;
    switch (c->ver) {
    case V403: case V500: case V511: nd = ((Dev511 *)p)->numDisplays; break;
    case V520: case V530: nd = ((Dev520 *)p)->numDisplays; break;
    case V540: case V542: nd = ((Dev540 *)p)->numDisplays; break;
    case V541: nd = ((Dev541 *)p)->numDisplays; break;
    default: nd = ((Dev600 *)p)->numDisplays; break;
    }
    if (display < 0 || display >= nd) return rc(c->ver, INVALID_ARGS);
    /* every version: int mode, then the chromaticities and luminances as doubles */
    struct Settings { int mode; DOUBLE red[2], green[2], blue[2], white[2], min_lum, max_lum, max_cll, max_fall; };
    if (!tt_mem_readable(settings, sizeof(Settings))) return rc(c->ver, INVALID_ARGS);
    Settings sv;
    memcpy(&sv, settings, sizeof sv);
    const Settings *s = &sv;
    enum { SDR, PQ, SCRGB, GAMMA22, DOLBY } kind;
    if (c->ver == V500) {   /* SDR, scRGB, PQ, DolbyVision */
        static const int m[] = { SDR, SCRGB, PQ, DOLBY };
        if ((unsigned)s->mode >= 4) return rc(c->ver, INVALID_ARGS);
        kind = (decltype(kind))m[s->mode];
    } else if (c->ver <= V520) {   /* SDR, HDR10_PQ, HDR10_scRGB, Freesync2_scRGB, DolbyVision */
        static const int m[] = { SDR, PQ, SCRGB, SCRGB, DOLBY };
        if ((unsigned)s->mode >= 5) return rc(c->ver, INVALID_ARGS);
        kind = (decltype(kind))m[s->mode];
    } else {   /* SDR, HDR10_PQ, HDR10_scRGB, FreesyncHDR_scRGB, FreesyncHDR_Gamma22, DolbyVision */
        static const int m[] = { SDR, PQ, SCRGB, SCRGB, GAMMA22, DOLBY };
        if ((unsigned)s->mode >= 6) return rc(c->ver, INVALID_ARGS);
        kind = (decltype(kind))m[s->mode];
    }
    if (kind == DOLBY) return rc(c->ver, EXT_NOT_SUPPORTED);   /* no Dolby Vision output on Linux */
    /* DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, ..._G10_NONE_P709 (scRGB), ..._G2084_NONE_P2020, ..._G22_NONE_P2020 */
    UINT cs = kind == PQ ? 12 : kind == SCRGB ? 1 : kind == GAMMA22 ? 17 : 0;
    DXGI_HDR_METADATA_HDR10 md;
    memset(&md, 0, sizeof md);
    auto prim = [](double v) { return (uint16_t)(v < 0 ? 0 : v > 1.3 ? 65000 : v * 50000 + 0.5); };
    md.RedPrimary[0] = prim(s->red[0]); md.RedPrimary[1] = prim(s->red[1]);
    md.GreenPrimary[0] = prim(s->green[0]); md.GreenPrimary[1] = prim(s->green[1]);
    md.BluePrimary[0] = prim(s->blue[0]); md.BluePrimary[1] = prim(s->blue[1]);
    md.WhitePoint[0] = prim(s->white[0]); md.WhitePoint[1] = prim(s->white[1]);
    md.MaxMasteringLuminance = s->max_lum > 0 ? (UINT)(s->max_lum + 0.5) : 0;
    md.MinMasteringLuminance = s->min_lum > 0 ? (UINT)(s->min_lum * 10000 + 0.5) : 0;
    md.MaxContentLightLevel = s->max_cll > 0 && s->max_cll < 65535 ? (uint16_t)(s->max_cll + 0.5) : 0;
    md.MaxFrameAverageLightLevel = s->max_fall > 0 && s->max_fall < 65535 ? (uint16_t)(s->max_fall + 0.5) : 0;
    int r = tt_amd_set_hdr(cs, md) ? 0 : rc(c->ver, DX_FAILURE);
    if (r && kind == SDR) r = 0;   /* SDR is what every swap chain shows without DXVK's HDR state */
    return r;
}

/* D3D11 through DXVK */
static CDECL int tt_agsDriverExtensionsDX11_CreateDevice(AGSContext *c, const DX11Create *cp, const void *ep, void *ret)
{
    (void)ep;   /* app/engine registration and the UAV slot of shader intrinsics: no driver to tell */
    if (!ctx_valid(c) || !cp || !ret || !tt_mem_readable(cp, sizeof(*cp))) return rc(vc(c), INVALID_ARGS);
    size_t rs = c->ver < V520 ? sizeof(DX11Ret511) : sizeof(DX11Ret520);
    if (!tt_mem_writable(ret, rs)) return rc(c->ver, INVALID_ARGS);
    DX11Create cpv;
    memcpy(&cpv, cp, sizeof cpv);
    memset(ret, 0, rs);
    auto create = (d3d11_create_t)tt_amd_native_proc("d3d11.dll", "D3D11CreateDevice");
    auto create_sc = (d3d11_create_sc_t)tt_amd_native_proc("d3d11.dll", "D3D11CreateDeviceAndSwapChain");
    if (!create || !create_sc) return rc(c->ver, MISSING_DLL);
    tt::IUnknown *dev = nullptr, *ctx = nullptr, *sc = nullptr;
    int level = 0;
    HRESULT hr = cpv.pSwapChainDesc
        ? create_sc(cpv.pAdapter, cpv.DriverType, cpv.Software, cpv.Flags, cpv.pFeatureLevels, cpv.FeatureLevels, cpv.SDKVersion,
                    cpv.pSwapChainDesc, &sc, &dev, &level, &ctx)
        : create(cpv.pAdapter, cpv.DriverType, cpv.Software, cpv.Flags, cpv.pFeatureLevels, cpv.FeatureLevels, cpv.SDKVersion, &dev, &level, &ctx);
    if (hr < 0 || !dev) return rc(c->ver, DX_FAILURE);
    c->dx11_ext = dx11_extensions(dev);
    c->dx11_dev = dev; c->dx11_ctx = ctx;   /* the context the 5.1/5.2 extension calls act on */
    if (c->ver < V520) {
        DX11Ret511 r = {};
        r.pDevice = dev; r.FeatureLevel = level; r.pImmediateContext = ctx; r.pSwapChain = sc; r.extensionsSupported = dx11_bits_v5(c->ver, c->dx11_ext);
        memcpy(ret, &r, sizeof r);
    } else {
        DX11Ret520 r = {};
        r.pDevice = dev; r.pImmediateContext = ctx; r.pSwapChain = sc; r.FeatureLevel = level;
        r.extensionsSupported = c->ver >= V600 ? c->dx11_ext : dx11_bits_v5(c->ver, c->dx11_ext);
        r.crossfireGPUCount = 1;
        memcpy(ret, &r, sizeof r);
    }
    return 0;
}
static void forget_device(AGSContext *c, tt::IUnknown *dev)
{
    if (dev && dev == c->dx11_dev) { c->dx11_dev = c->dx11_ctx = nullptr; c->dx11_ext = 0; }
}
/* 5.1: (context, device, references); 5.2 on also the immediate context and its references */
static CDECL int tt_agsDriverExtensionsDX11_DestroyDevice(AGSContext *c, tt::IUnknown *dev, unsigned *dev_refs, tt::IUnknown *ctx, unsigned *ctx_refs)
{
    if (!ctx_valid(c)) return rc(vc(nullptr), INVALID_ARGS);
    if (dev_refs && !tt_mem_writable(dev_refs, sizeof(*dev_refs))) return rc(c->ver, INVALID_ARGS);
    if (c->ver >= V520 && ctx_refs && !tt_mem_writable(ctx_refs, sizeof(*ctx_refs))) return rc(c->ver, INVALID_ARGS);
    forget_device(c, dev);
    if (c->ver >= V520 && ctx) { ULONG r = ctx->Release(); if (ctx_refs) { unsigned ur = (unsigned)r; memcpy(ctx_refs, &ur, sizeof ur); } }
    if (dev) { ULONG r = dev->Release(); if (dev_refs) { unsigned ur = (unsigned)r; memcpy(dev_refs, &ur, sizeof ur); } }
    return 0;
}
/* 4.x, 5.0: the extensions of a device the game created; the calls then act on its immediate context */
static CDECL int tt_agsDriverExtensionsDX11_Init(AGSContext *c, tt::IUnknown *dev, unsigned uav_slot, unsigned *ext)
{
    (void)uav_slot;   /* shader intrinsics: not offered */
    if (!ctx_valid(c) || !ext || !tt_mem_writable(ext, sizeof(*ext))) return rc(vc(c), INVALID_ARGS);
    unsigned zero = 0;
    memcpy(ext, &zero, sizeof zero);
    c->dx11_dev = c->dx11_ctx = nullptr; c->dx11_ext = 0;
    if (!dev) return 0;
    tt::IUnknown *ctx = nullptr;
    ((ID3D11Device *)dev)->GetImmediateContext(&ctx);
    if (!ctx) return 0;
    ctx->Release();   /* the device keeps it alive */
    c->dx11_dev = dev; c->dx11_ctx = ctx;
    c->dx11_ext = dx11_extensions(dev);
    unsigned bits = dx11_bits_v5(c->ver, c->dx11_ext);
    memcpy(ext, &bits, sizeof bits);
    return 0;
}
static CDECL int tt_agsDriverExtensions_Init(AGSContext *c, tt::IUnknown *dev, unsigned *ext) { return tt_agsDriverExtensionsDX11_Init(c, dev, 7, ext); }
static CDECL int tt_agsDriverExtensionsDX11_DeInit(AGSContext *c)
{
    if (!ctx_valid(c)) return rc(vc(nullptr), INVALID_ARGS);
    c->dx11_dev = c->dx11_ctx = nullptr; c->dx11_ext = 0;
    return 0;
}

/* The extension calls: from 5.3 on (context, device context, ...), before (context, ...) on the immediate context.
 * One export serves both: its entry thunk reads the version from the AGSContext (its first field) and jumps to the
 * matching function with the arguments untouched (on x64 the float arguments sit in other xmm registers, so no C
 * signature fits both). A NULL context takes the 5.3 path, which reports INVALID_ARGS. */
#define AGS_HIDDEN extern "C" __attribute__((visibility("hidden"), used)) CDECL
#ifdef __x86_64__
#define AGS_ENTRY(name) \
    extern "C" __attribute__((naked, used)) void tt_ags_##name##_entry() \
    { __asm__ volatile("testq %%rcx, %%rcx\n\tjz tt_ags_" #name "_new\n\tcmpl %0, (%%rcx)\n\tjb tt_ags_" #name "_old\n\tjmp tt_ags_" #name "_new" :: "i"(V530)); }
#else
#define AGS_ENTRY(name) \
    extern "C" __attribute__((naked, used)) void tt_ags_##name##_entry() \
    { __asm__ volatile("movl 4(%%esp), %%eax\n\ttestl %%eax, %%eax\n\tjz tt_ags_" #name "_new\n\tcmpl %0, (%%eax)\n\tjb tt_ags_" #name "_old\n\tjmp tt_ags_" #name "_new" :: "i"(V530)); }
#endif

static int depth_bounds(AGSContext *c, tt::IUnknown *dc, bool enabled, float min, float max)
{
    if (!ctx_valid(c)) return rc(vc(nullptr), INVALID_ARGS);
    ID3D11VkExtContext *e = (c->dx11_ext & X11_DEPTH_BOUNDS) ? ext_context(c, dc) : nullptr;
    if (!e) return rc(c->ver, EXT_NOT_SUPPORTED);
    e->SetDepthBoundsTest(enabled, min, max);
    e->Release();
    return 0;
}
AGS_HIDDEN int tt_ags_depth_new(AGSContext *c, tt::IUnknown *dc, bool enabled, float min, float max) { return depth_bounds(c, dc, enabled, min, max); }
AGS_HIDDEN int tt_ags_depth_old(AGSContext *c, bool enabled, float min, float max) { return depth_bounds(c, ctx_valid(c) ? c->dx11_ctx : nullptr, enabled, min, max); }
AGS_ENTRY(depth)

static int uav_overlap(AGSContext *c, tt::IUnknown *dc, bool on)
{
    if (!ctx_valid(c)) return rc(vc(nullptr), INVALID_ARGS);
    ID3D11VkExtContext *e = (c->dx11_ext & X11_UAV_OVERLAP) ? ext_context(c, dc) : nullptr;
    if (!e) return rc(c->ver, EXT_NOT_SUPPORTED);
    e->SetBarrierControl(on ? 1u /* D3D11_VK_BARRIER_CONTROL_IGNORE_WRITE_AFTER_WRITE */ : 0u);
    e->Release();
    return 0;
}
AGS_HIDDEN int tt_ags_uavbegin_new(AGSContext *c, tt::IUnknown *dc) { return uav_overlap(c, dc, true); }
AGS_HIDDEN int tt_ags_uavbegin_old(AGSContext *c) { return uav_overlap(c, ctx_valid(c) ? c->dx11_ctx : nullptr, true); }
AGS_HIDDEN int tt_ags_uavend_new(AGSContext *c, tt::IUnknown *dc) { return uav_overlap(c, dc, false); }
AGS_HIDDEN int tt_ags_uavend_old(AGSContext *c) { return uav_overlap(c, ctx_valid(c) ? c->dx11_ctx : nullptr, false); }
AGS_ENTRY(uavbegin)
AGS_ENTRY(uavend)

static int mdi(AGSContext *c, tt::IUnknown *dc, bool indexed, unsigned n, tt::IUnknown *args, unsigned off, unsigned stride)
{
    if (!ctx_valid(c)) return rc(vc(nullptr), INVALID_ARGS);
    ID3D11VkExtContext *e = (c->dx11_ext & X11_MDI) ? ext_context(c, dc) : nullptr;
    if (!e) return rc(c->ver, EXT_NOT_SUPPORTED);
    if (indexed) e->MultiDrawIndexedIndirect(n, args, off, stride);
    else e->MultiDrawIndirect(n, args, off, stride);
    e->Release();
    return 0;
}
AGS_HIDDEN int tt_ags_mdi_new(AGSContext *c, tt::IUnknown *dc, unsigned n, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi(c, dc, false, n, args, off, stride); }
AGS_HIDDEN int tt_ags_mdi_old(AGSContext *c, unsigned n, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi(c, ctx_valid(c) ? c->dx11_ctx : nullptr, false, n, args, off, stride); }
AGS_HIDDEN int tt_ags_mdii_new(AGSContext *c, tt::IUnknown *dc, unsigned n, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi(c, dc, true, n, args, off, stride); }
AGS_HIDDEN int tt_ags_mdii_old(AGSContext *c, unsigned n, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi(c, ctx_valid(c) ? c->dx11_ctx : nullptr, true, n, args, off, stride); }
AGS_ENTRY(mdi)
AGS_ENTRY(mdii)

/* the most draws the argument buffer holds from off on: AGS's count variants have no maximum of their own. A draw
 * needs its argument block (D3D11_DRAW_INSTANCED_INDIRECT_ARGS 16 bytes, ..._INDEXED_... 20), not a whole stride
 * (bug: (size - off) / stride dropped the last draw of a buffer that ends right after its arguments). */
static uint32_t max_draws(tt::IUnknown *args, unsigned off, unsigned stride, unsigned arg_size)
{
    if (!args || !stride) return 0;
    UINT desc[6] = {};
    ((ID3D11Buffer *)args)->GetDesc(desc);   /* the game passes an ID3D11Buffer */
    if (desc[0] < off || desc[0] - off < arg_size) return 0;
    return (desc[0] - off - arg_size) / stride + 1;
}
static int mdi_count(AGSContext *c, tt::IUnknown *dc, bool indexed, tt::IUnknown *count, unsigned count_off, tt::IUnknown *args, unsigned off, unsigned stride)
{
    if (!ctx_valid(c)) return rc(vc(nullptr), INVALID_ARGS);
    ID3D11VkExtContext *e = (c->dx11_ext & X11_MDI_COUNT) ? ext_context(c, dc) : nullptr;
    if (!e) return rc(c->ver, EXT_NOT_SUPPORTED);
    if (indexed) e->MultiDrawIndexedIndirectCount(max_draws(args, off, stride, 20), count, count_off, args, off, stride);
    else e->MultiDrawIndirectCount(max_draws(args, off, stride, 16), count, count_off, args, off, stride);
    e->Release();
    return 0;
}
AGS_HIDDEN int tt_ags_mdic_new(AGSContext *c, tt::IUnknown *dc, tt::IUnknown *count, unsigned coff, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi_count(c, dc, false, count, coff, args, off, stride); }
AGS_HIDDEN int tt_ags_mdic_old(AGSContext *c, tt::IUnknown *count, unsigned coff, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi_count(c, ctx_valid(c) ? c->dx11_ctx : nullptr, false, count, coff, args, off, stride); }
AGS_HIDDEN int tt_ags_mdiic_new(AGSContext *c, tt::IUnknown *dc, tt::IUnknown *count, unsigned coff, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi_count(c, dc, true, count, coff, args, off, stride); }
AGS_HIDDEN int tt_ags_mdiic_old(AGSContext *c, tt::IUnknown *count, unsigned coff, tt::IUnknown *args, unsigned off, unsigned stride) { return mdi_count(c, ctx_valid(c) ? c->dx11_ctx : nullptr, true, count, coff, args, off, stride); }
AGS_ENTRY(mdic)
AGS_ENTRY(mdiic)
#undef AGS_ENTRY
#undef AGS_HIDDEN

/* hints with no observable effect */
static CDECL int tt_agsDriverExtensionsDX11_SetMaxAsyncCompileThreadCount(AGSContext *c, unsigned) { return ctx_valid(c) ? 0 : rc(vc(nullptr), INVALID_ARGS); }
static CDECL int tt_agsDriverExtensionsDX11_SetDiskShaderCacheEnabled(AGSContext *c, int) { return ctx_valid(c) ? 0 : rc(vc(nullptr), INVALID_ARGS); }
static CDECL int tt_agsDriverExtensionsDX11_NumPendingAsyncCompileJobs(AGSContext *c, unsigned *n)
{
    if (!ctx_valid(c) || !n || !tt_mem_writable(n, sizeof(*n))) return rc(vc(c), INVALID_ARGS);
    unsigned zero = 0;
    memcpy(n, &zero, sizeof zero);
    return 0;
}
static CDECL int tt_agsDriverExtensionsDX11_GetMaxClipRects(AGSContext *c, unsigned *n)
{
    if (!ctx_valid(c) || !n || !tt_mem_writable(n, sizeof(*n))) return rc(vc(c), INVALID_ARGS);
    unsigned zero = 0;
    memcpy(n, &zero, sizeof zero);
    return rc(c->ver, EXT_NOT_SUPPORTED);
}
/* driver features DXVK has no equivalent for (Crossfire resources, breadcrumbs, clip rects, multi-view, topologies) */
static CDECL int ags_dx11_not_supported(AGSContext *c) { return rc(vc(c), ctx_valid(c) ? EXT_NOT_SUPPORTED : INVALID_ARGS); }
/* the out-pointer of agsDriverExtensionsDX11_CreateBuffer / CreateTexture*: (context, desc, data, out, ...) */
static CDECL int ags_dx11_create_not_supported(AGSContext *c, const void *, const void *, void **out)
{
    if (out) {
        if (!tt_mem_writable(out, sizeof(*out))) return rc(vc(c), INVALID_ARGS);
        void *nullp = nullptr;
        memcpy(out, &nullp, sizeof nullp);
    }
    return ags_dx11_not_supported(c);
}

/* D3D12 through VKD3D-Proton */
static unsigned dx12_extensions(Ver v, tt::IUnknown *dev, unsigned uav_slot, bool slot_given)
{
    ID3D12DeviceExt3 *ext = nullptr;
    if (dev->QueryInterface(IID_ID3D12DeviceExt3, (void **)&ext) < 0 || !ext) return 0;
    unsigned bits = 0;   /* AGS 6 bitfield = VKD3D-Proton's D3D12_AGS_EXTENSION numbering */
    for (unsigned i = 0; i < 13; i++) if (ext->SupportsAGSExtension(i)) bits |= 1u << i;
    if ((bits & 1u << 4 /* UAV_BIND_SLOT */) && slot_given) ext->SetAGSUAVSlot(uav_slot);
    ext->Release();
    if (v >= V600) return bits;
    /* AGS 5 numbering: intrinsics16 = bits 0-7, intrinsics17 = 8-9, user markers 10, app registration 11, UAV bind slot 12,
     * intrinsics19 = draw index 13 + atomic U64 14 (5.4.0 on), base vertex 15, base instance 16, wave size 17 (5.4.2) */
    unsigned r = 0;
    if (bits & 1u << 0) r |= 0xFF;
    if (bits & 1u << 1) r |= 0x300;
    if (bits & 1u << 2) r |= 1u << 10;
    if (bits & 1u << 3) r |= 1u << 11;
    if (v >= V540) {
        if (bits & 1u << 4) r |= 1u << 12;
        if (bits & 1u << 5) r |= 3u << 13;
    }
    if (v >= V542) {
        if (bits & 1u << 6) r |= 1u << 15;
        if (bits & 1u << 7) r |= 1u << 16;
        if (bits & 1u << 8) r |= 1u << 17;
    }
    return r;
}
static CDECL int tt_agsDriverExtensionsDX12_CreateDevice(AGSContext *c, const DX12Create *cp, const DX12Ext *ep, DX12Ret *ret)
{
    if (!ctx_valid(c) || !cp || !ret || !tt_mem_readable(cp, sizeof(*cp)) || !tt_mem_writable(ret, sizeof(*ret)))
        return rc(vc(c), INVALID_ARGS);
    bool slot = ep && c->ver >= V540;   /* uavSlot exists from 5.4.0 on */
    unsigned uav_slot = 0;
    if (ep) {
        size_t esz = slot ? sizeof(DX12Ext) : offsetof(DX12Ext, uavSlot);
        if (!tt_mem_readable(ep, esz)) return rc(c->ver, INVALID_ARGS);
        if (slot) memcpy(&uav_slot, &ep->uavSlot, sizeof uav_slot);
    }
    DX12Create cpv;
    memcpy(&cpv, cp, sizeof cpv);
    DX12Ret out = {};
    memcpy(ret, &out, sizeof out);
    auto create = (d3d12_create_t)tt_amd_native_proc("d3d12.dll", "D3D12CreateDevice");
    if (!create) return rc(c->ver, MISSING_DLL);
    void *dev = nullptr;
    if (create(cpv.pAdapter, cpv.FeatureLevel, cpv.iid, &dev) < 0 || !dev) return rc(c->ver, DX_FAILURE);
    out.pDevice = (tt::IUnknown *)dev;
    out.extensionsSupported = dx12_extensions(c->ver, out.pDevice, uav_slot, slot);
    memcpy(ret, &out, sizeof out);
    return 0;
}
static CDECL int tt_agsDriverExtensionsDX12_DestroyDevice(AGSContext *c, tt::IUnknown *dev, unsigned *refs)
{
    if (!ctx_valid(c)) return rc(vc(nullptr), INVALID_ARGS);
    if (refs && !tt_mem_writable(refs, sizeof(*refs))) return rc(c->ver, INVALID_ARGS);
    if (dev) { ULONG r = dev->Release(); if (refs) { unsigned ur = (unsigned)r; memcpy(refs, &ur, sizeof ur); } }
    return 0;
}
/* 4.x - 5.1: extensions of a device the game created */
static CDECL int tt_agsDriverExtensionsDX12_Init(AGSContext *c, tt::IUnknown *dev, unsigned *ext)
{
    if (!ctx_valid(c) || !ext || !tt_mem_writable(ext, sizeof(*ext))) return rc(vc(c), INVALID_ARGS);
    unsigned bits = dev ? dx12_extensions(c->ver, dev, 0, false) : 0;
    memcpy(ext, &bits, sizeof bits);
    return 0;
}
static CDECL int tt_agsDriverExtensionsDX12_DeInit(AGSContext *c) { return ctx_valid(c) ? 0 : rc(vc(nullptr), INVALID_ARGS); }
/* user markers (PIX/RGP): there is no AMD profiler to receive them */
static CDECL int tt_agsDriverExtensionsDX12_PushMarker(AGSContext *c, tt::IUnknown *, const char *name)
{
    if (!ctx_valid(c) || (name && !tt_mem_readable(name, 1))) return rc(vc(c), INVALID_ARGS);
    return 0;
}
static CDECL int tt_agsDriverExtensionsDX12_PopMarker(AGSContext *c, tt::IUnknown *) { return ctx_valid(c) ? 0 : rc(vc(nullptr), INVALID_ARGS); }
static CDECL int tt_agsDriverExtensionsDX12_SetMarker(AGSContext *c, tt::IUnknown *, const char *name)
{
    if (!ctx_valid(c) || (name && !tt_mem_readable(name, 1))) return rc(vc(c), INVALID_ARGS);
    return 0;
}

#define NS(n) { #n, (void *)ags_dx11_not_supported }
#define E(n, f) { #n, (void *)tt_ags_##f##_entry }
TT_EXPORTS(AGS_DLL, amd_ags,
    TT_X(agsGetVersionNumber), TT_X(agsInit), TT_X(agsDeInit), TT_X(agsInitialize), { "agsDeInitialize", (void *)tt_agsDeInit },
    TT_X(agsGetGPUInfo), TT_X(agsCheckDriverVersion), TT_X(agsGetTotalGPUCount), TT_X(agsGetGPUMemorySize), TT_X(agsGetEyefinityConfigInfo),
    TT_X(agsGetCrossfireGPUCount), TT_X(agsDriverExtensions_SetCrossfireMode), TT_X(agsSetDisplayMode),
    TT_X(agsDriverExtensionsDX11_CreateDevice), TT_X(agsDriverExtensionsDX11_DestroyDevice), TT_X(agsDriverExtensionsDX11_Init),
    TT_X(agsDriverExtensions_Init), TT_X(agsDriverExtensionsDX11_DeInit), { "agsDriverExtensions_DeInit", (void *)tt_agsDriverExtensionsDX11_DeInit },
    E(agsDriverExtensionsDX11_SetDepthBounds, depth), E(agsDriverExtensionsDX11_BeginUAVOverlap, uavbegin),
    E(agsDriverExtensionsDX11_EndUAVOverlap, uavend), E(agsDriverExtensions_SetDepthBounds, depth),
    E(agsDriverExtensions_BeginUAVOverlap, uavbegin), E(agsDriverExtensions_EndUAVOverlap, uavend),
    E(agsDriverExtensionsDX11_MultiDrawInstancedIndirect, mdi), E(agsDriverExtensionsDX11_MultiDrawIndexedInstancedIndirect, mdii),
    E(agsDriverExtensionsDX11_MultiDrawInstancedIndirectCountIndirect, mdic), E(agsDriverExtensionsDX11_MultiDrawIndexedInstancedIndirectCountIndirect, mdiic),
    E(agsDriverExtensions_MultiDrawInstancedIndirect, mdi), E(agsDriverExtensions_MultiDrawIndexedInstancedIndirect, mdii),
    TT_X(agsDriverExtensionsDX11_SetMaxAsyncCompileThreadCount), TT_X(agsDriverExtensionsDX11_SetDiskShaderCacheEnabled),
    TT_X(agsDriverExtensionsDX11_NumPendingAsyncCompileJobs), TT_X(agsDriverExtensionsDX11_GetMaxClipRects),
    NS(agsDriverExtensionsDX11_SetClipRects), NS(agsDriverExtensionsDX11_SetViewBroadcastMasks), NS(agsDriverExtensionsDX11_WriteBreadcrumb),
    NS(agsDriverExtensionsDX11_IASetPrimitiveTopology), NS(agsDriverExtensions_IASetPrimitiveTopology),
    NS(agsDriverExtensionsDX11_NotifyResourceEndWrites), NS(agsDriverExtensionsDX11_NotifyResourceBeginAllAccess),
    NS(agsDriverExtensionsDX11_NotifyResourceEndAllAccess), NS(agsDriverExtensions_NotifyResourceEndWrites),
    NS(agsDriverExtensions_NotifyResourceBeginAllAccess), NS(agsDriverExtensions_NotifyResourceEndAllAccess),
    { "agsDriverExtensionsDX11_CreateBuffer", (void *)ags_dx11_create_not_supported },
    { "agsDriverExtensionsDX11_CreateTexture1D", (void *)ags_dx11_create_not_supported },
    { "agsDriverExtensionsDX11_CreateTexture2D", (void *)ags_dx11_create_not_supported },
    { "agsDriverExtensionsDX11_CreateTexture3D", (void *)ags_dx11_create_not_supported },
    { "agsDriverExtensions_CreateBuffer", (void *)ags_dx11_create_not_supported },
    { "agsDriverExtensions_CreateTexture1D", (void *)ags_dx11_create_not_supported },
    { "agsDriverExtensions_CreateTexture2D", (void *)ags_dx11_create_not_supported },
    { "agsDriverExtensions_CreateTexture3D", (void *)ags_dx11_create_not_supported },
    TT_X(agsDriverExtensionsDX12_CreateDevice), TT_X(agsDriverExtensionsDX12_DestroyDevice), TT_X(agsDriverExtensionsDX12_Init),
    TT_X(agsDriverExtensionsDX12_DeInit), TT_X(agsDriverExtensionsDX12_PushMarker), TT_X(agsDriverExtensionsDX12_PopMarker),
    TT_X(agsDriverExtensionsDX12_SetMarker))
#undef NS
#undef E
