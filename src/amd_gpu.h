/*
 * The GPUs and monitors as AMD's driver libraries describe them (src/amd_gpu.cpp), for the builtin
 * amd_ags_x64/amd_ags_x86 (src/amd_ags.cpp), atiadlxx/atiadlxy (src/amd_adl.cpp) and amdxc64.
 */
#pragma once
#include "titania.h"
#include "user.h"

/* AGS's AsicFamily (6.3 numbering; older AGS versions clamp to their newest member) */
enum { TT_ASIC_UNKNOWN, TT_ASIC_PREGCN, TT_ASIC_GCN1, TT_ASIC_GCN2, TT_ASIC_GCN3, TT_ASIC_GCN4, TT_ASIC_VEGA,
       TT_ASIC_RDNA, TT_ASIC_RDNA2, TT_ASIC_RDNA3, TT_ASIC_RDNA4 };

struct tt_gpu {
    /* Vulkan (host driver) */
    uint32_t vendor, device;
    char name[256];               /* VkPhysicalDeviceProperties::deviceName, as DXVK's adapter description */
    bool integrated;
    uint64_t local_bytes;         /* the largest DEVICE_LOCAL heap */
    uint64_t shared_bytes;        /* the largest other heap (system memory the GPU can use) */
    /* PCI (VK_EXT_pci_bus_info + sysfs) */
    bool pci;
    uint32_t domain, bus, dev, func;
    uint32_t revision, subsys;    /* subsystem device << 16 | subsystem vendor */
    /* amdgpu kernel driver (AMDGPU_INFO_DEV_INFO); zero when the query failed */
    bool amdgpu;
    int asic_family;              /* TT_ASIC_* */
    int num_cu, num_wgp, num_rops;
    int core_mhz, mem_mhz;        /* maximum clocks */
    int mem_bandwidth;            /* MB/s */
    int vram_bits;                /* memory bus width */
    float tflops;
    const char *vram_type;        /* "GDDR5", "HBM", ... */
};

/* The integrated and discrete GPUs in DXGI's adapter order (DXVK: discrete first). Computed once per
 * process; the array lives as long as the process. */
int tt_gpu_list(const tt_gpu **out);
/* the host's Vulkan physical devices of any type (0: no driver, -1: not known, an error that may pass; enumerated once
 * with tt_gpu_list) */
int tt_vk_device_count(void);
/* the same, asked in a child process (safe under the loader lock) unless a process of this prefix and boot has seen one: false only when it says 0 */
bool tt_vk_has_device(void);
/* only whether one has been seen, at most one look at a file */
bool tt_vk_seen_device(void);
/* vkCreateInstance or vkEnumeratePhysicalDevices failed with this VkResult: when that means no device, the next process asks again */
void tt_vk_failed(int r);
/* An AMD GPU the driver libraries describe: listed by Vulkan and not hidden (PROTON_HIDE_AMD_GPU,
 * WINE_HIDE_AMD_GPU make DXVK report another vendor) */
bool tt_gpu_is_amd(const tt_gpu &g);
int tt_gpu_amd_count(void);
/* loader.cpp: is there an AMD GPU at all (sysfs, cheap: no Vulkan)? Decides whether atiadlxx and
 * amdxc64 exist, as they only do on Windows with AMD's driver installed. */
bool tt_amd_gpu_installed(void);
/* the GPU's sysfs directory ("/sys/bus/pci/devices/0000:01:00.0"), "" without PCI information */
void tt_gpu_sysfs(const tt_gpu &g, char *out, size_t n);
/* the first integer in a sysfs file under the GPU's directory, or a fallback */
long long tt_gpu_sysfs_int(const tt_gpu &g, const char *rel, long long fallback);

/* the monitors (all on the first AMD GPU: Titania composites on one) */
struct tt_gpu_display {
    char name[64];                /* EDID display name, else the PNP hardware ID */
    char gdi[32];                 /* "\\.\DISPLAY1" */
    bool primary;
    int x, y, w, h;               /* desktop rectangle */
    int max_w, max_h;
    float hz, max_hz;
    /* from DXGI (DXVK's IDXGIOutput6::GetDesc1) when it is available */
    bool hdr10;                   /* DXGI reports the PQ (HDR10) colour space */
    double red[2], green[2], blue[2], white[2];
    double min_lum, max_lum, max_full_frame_lum;
    /* EDID */
    uint16_t mfg, product;
    uint32_t serial;
    /* variable refresh (FreeSync / Adaptive-Sync): the DRM connector's vrr_capable, else the EDID; the range
     * from the EDID's range limits */
    bool vrr;
    float vrr_min_hz, vrr_max_hz;
};
/* a snapshot of the monitors now; with_dxgi: also ask DXGI for the HDR state (loads DXVK's dxgi.dll) */
int tt_gpu_displays(tt_gpu_display *out, int max, bool with_dxgi);

/* the driver version AMD's libraries report (Proton reports the same, so games treat it alike) */
extern const char tt_amd_driver_version[];     /* "99.19.02-230831a-396538C-AMD-Software-Adrenalin-Edition" */
extern const char tt_amd_software_version[];   /* "99.10.2" */

/* native DLLs (DXVK, VKD3D-Proton): load, run DllMain, find an export; NULL when absent */
void *tt_amd_native_proc(const char *dll, const char *fn);

/* The interfaces of DXGI (DXVK), D3D11 (DXVK) and D3D12 (VKD3D-Proton) these libraries call. NOT in an
 * anonymous namespace: with internal linkage GCC devirtualises calls on the native objects to
 * __cxa_pure_virtual (CLAUDE.md, known gotchas). _N() are slots this code never calls. */
#include "com.h"
namespace amd_ifaces {
#define AMD_SLOT(n) virtual void WINAPI _##n() = 0;
struct IDXGIObject : tt::IUnknown { AMD_SLOT(3) AMD_SLOT(4) AMD_SLOT(5) AMD_SLOT(6) };
struct DXGI_OUTPUT_DESC1 {
    WCHAR DeviceName[32]; RECT DesktopCoordinates; BOOL AttachedToDesktop; UINT Rotation; void *Monitor;
    UINT BitsPerColor; UINT ColorSpace; float RedPrimary[2], GreenPrimary[2], BluePrimary[2], WhitePoint[2];
    float MinLuminance, MaxLuminance, MaxFullFrameLuminance;
};
struct IDXGIOutput6 : IDXGIObject {
    AMD_SLOT(7) AMD_SLOT(8) AMD_SLOT(9) AMD_SLOT(10) AMD_SLOT(11) AMD_SLOT(12) AMD_SLOT(13) AMD_SLOT(14) AMD_SLOT(15) AMD_SLOT(16)
    AMD_SLOT(17) AMD_SLOT(18) AMD_SLOT(19) AMD_SLOT(20) AMD_SLOT(21) AMD_SLOT(22) AMD_SLOT(23) AMD_SLOT(24) AMD_SLOT(25) AMD_SLOT(26)
    virtual HRESULT WINAPI GetDesc1(DXGI_OUTPUT_DESC1 *desc) = 0;
};
struct IDXGIAdapter1 : IDXGIObject {
    virtual HRESULT WINAPI EnumOutputs(UINT i, tt::IUnknown **out) = 0;
};
struct IDXGIFactory1 : IDXGIObject {
    AMD_SLOT(7) AMD_SLOT(8) AMD_SLOT(9) AMD_SLOT(10) AMD_SLOT(11)
    virtual HRESULT WINAPI EnumAdapters1(UINT i, IDXGIAdapter1 **out) = 0;
};
struct DXGI_HDR_METADATA_HDR10 {
    uint16_t RedPrimary[2], GreenPrimary[2], BluePrimary[2], WhitePoint[2];
    UINT MaxMasteringLuminance, MinMasteringLuminance; uint16_t MaxContentLightLevel, MaxFrameAverageLightLevel;
};
/* DXVK's dxgi_interfaces.h */
struct IDXGIVkInteropFactory1 : tt::IUnknown {
    AMD_SLOT(3)
    virtual HRESULT WINAPI GetGlobalHDRState(UINT *color_space, DXGI_HDR_METADATA_HDR10 *md) = 0;
    virtual HRESULT WINAPI SetGlobalHDRState(UINT color_space, const DXGI_HDR_METADATA_HDR10 *md) = 0;
};
/* DXVK's d3d11_interfaces.h */
struct ID3D11VkExtDevice : tt::IUnknown { virtual BOOL WINAPI GetExtensionSupport(UINT ext) = 0; };
struct ID3D11VkExtContext : tt::IUnknown {
    virtual void WINAPI MultiDrawIndirect(UINT n, tt::IUnknown *args, UINT off, UINT stride) = 0;
    virtual void WINAPI MultiDrawIndexedIndirect(UINT n, tt::IUnknown *args, UINT off, UINT stride) = 0;
    virtual void WINAPI MultiDrawIndirectCount(UINT max, tt::IUnknown *count, UINT count_off, tt::IUnknown *args, UINT off, UINT stride) = 0;
    virtual void WINAPI MultiDrawIndexedIndirectCount(UINT max, tt::IUnknown *count, UINT count_off, tt::IUnknown *args, UINT off, UINT stride) = 0;
    virtual void WINAPI SetDepthBoundsTest(BOOL enable, float min, float max) = 0;
    virtual void WINAPI SetBarrierControl(UINT flags) = 0;
};
struct ID3D11Device : tt::IUnknown {
    AMD_SLOT(3) AMD_SLOT(4) AMD_SLOT(5) AMD_SLOT(6) AMD_SLOT(7) AMD_SLOT(8) AMD_SLOT(9) AMD_SLOT(10) AMD_SLOT(11) AMD_SLOT(12)
    AMD_SLOT(13) AMD_SLOT(14) AMD_SLOT(15) AMD_SLOT(16) AMD_SLOT(17) AMD_SLOT(18) AMD_SLOT(19) AMD_SLOT(20) AMD_SLOT(21) AMD_SLOT(22)
    AMD_SLOT(23) AMD_SLOT(24) AMD_SLOT(25) AMD_SLOT(26) AMD_SLOT(27) AMD_SLOT(28) AMD_SLOT(29) AMD_SLOT(30) AMD_SLOT(31) AMD_SLOT(32)
    AMD_SLOT(33) AMD_SLOT(34) AMD_SLOT(35) AMD_SLOT(36) AMD_SLOT(37) AMD_SLOT(38) AMD_SLOT(39)
    virtual void WINAPI GetImmediateContext(tt::IUnknown **ctx) = 0;   /* AddRefs */
};
struct ID3D11Buffer : tt::IUnknown {
    AMD_SLOT(3) AMD_SLOT(4) AMD_SLOT(5) AMD_SLOT(6) AMD_SLOT(7) AMD_SLOT(8) AMD_SLOT(9)
    virtual void WINAPI GetDesc(UINT *desc /* D3D11_BUFFER_DESC: ByteWidth first, 6 UINTs */) = 0;
};
/* VKD3D-Proton's vkd3d_device_vkd3d_ext.idl */
struct ID3D12DeviceExt3 : tt::IUnknown {
    AMD_SLOT(3) AMD_SLOT(4) AMD_SLOT(5) AMD_SLOT(6) AMD_SLOT(7) AMD_SLOT(8) AMD_SLOT(9) AMD_SLOT(10) AMD_SLOT(11) AMD_SLOT(12)
    AMD_SLOT(13) AMD_SLOT(14) AMD_SLOT(15)
    virtual BOOL WINAPI SupportsAGSExtension(UINT ext) = 0;
    virtual HRESULT WINAPI SetAGSUAVSlot(UINT slot) = 0;
};
#undef AMD_SLOT
}
/* DXVK's global HDR state (IDXGIVkInteropFactory1::SetGlobalHDRState), which its swap chains use: false when
 * DXVK's dxgi.dll is absent or refuses (AGS agsSetDisplayMode, ADL Display_SourceContentAttribute_Set) */
bool tt_amd_set_hdr(UINT colour_space, const amd_ifaces::DXGI_HDR_METADATA_HDR10 &md);
/* VKD3D-Proton's D3D12_AGS_EXTENSION_WMMA_FP8 (vkd3d_vk_includes.h: values from 100, outside AGS's bitfield) */
enum { TT_D3D12_AGS_EXTENSION_WMMA_FP8 = 100, TT_D3D12_AGS_EXTENSION_WMMA_FP8_NATIVE = 101 };
TT_GUID(IID_IDXGIFactory1_amd, 0x770aae78, 0xf26f, 0x4dba, 0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87);
TT_GUID(IID_IDXGIOutput6_amd, 0x068346e8, 0xaaec, 0x4b84, 0xad, 0xd7, 0x13, 0x7f, 0x51, 0x3f, 0x77, 0xa1);
TT_GUID(IID_IDXGIVkInteropFactory1, 0x2a289dbd, 0x2d0a, 0x4a51, 0x89, 0xf7, 0xf2, 0xad, 0xce, 0x46, 0x5c, 0xd6);
TT_GUID(IID_ID3D11VkExtDevice, 0x8a6e3c42, 0xf74c, 0x45b7, 0x82, 0x65, 0xa2, 0x31, 0xb6, 0x77, 0xca, 0x17);
TT_GUID(IID_ID3D11VkExtContext, 0xfd0bca13, 0x5cb6, 0x4c3a, 0x98, 0x7e, 0x47, 0x50, 0xde, 0x2c, 0xa7, 0x91);
TT_GUID(IID_ID3D12DeviceExt3, 0x3aefa75c, 0xc9f3, 0x4b7f, 0xa1, 0x80, 0x5d, 0xf6, 0x95, 0xd0, 0x83, 0xbf);
