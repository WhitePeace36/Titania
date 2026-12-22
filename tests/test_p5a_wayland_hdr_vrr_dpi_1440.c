/* Phase 5 Wave 5A regression test: Pure-Wayland HDR (wp-color-management-v1 / EDID CTA-861 /
 * DisplayConfig / DXGI HDR10), VRR / tearing control (QDC_VIRTUAL_REFRESH_RATE_AWARE +
 * IDXGIFactory5::CheckFeatureSupport), and Mixed-DPI Multi-Monitor Fractional Scaling
 * (100/125/150/175/200% DPI, rounding parity, probing, and WM_DPICHANGED). */
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000C
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dxgi1_6.h>
#include <d3d11.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif
#ifndef WM_DPICHANGED_BEFOREPARENT
#define WM_DPICHANGED_BEFOREPARENT 0x02E2
#endif
#ifndef WM_DPICHANGED_AFTERPARENT
#define WM_DPICHANGED_AFTERPARENT 0x02E3
#endif
#ifndef QDC_VIRTUAL_REFRESH_RATE_AWARE
#define QDC_VIRTUAL_REFRESH_RATE_AWARE 0x00000040
#endif
#ifndef DISPLAYCONFIG_PATH_BOOST_REFRESH_RATE
#define DISPLAYCONFIG_PATH_BOOST_REFRESH_RATE 0x00000010
#endif

typedef struct {
    DISPLAYCONFIG_DEVICE_INFO_HEADER header;
    UINT32 value;
    DISPLAYCONFIG_COLOR_ENCODING colorEncoding;
    UINT32 bitsPerColorChannel;
    UINT32 activeColorMode;
} DC_ADV_COLOR_INFO_2;

typedef struct {
    DISPLAYCONFIG_DEVICE_INFO_HEADER header;
    UINT32 value;
} DC_SET_COLOR_STATE;

static void write_file_bytes(const char *path, const void *buf, DWORD len)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(f, buf, len, &wr, NULL) && wr == len);
        CloseHandle(f);
    }
}

/* Build a 256-byte EDID: 128B Base EDID (10-bit digital, VRR range 48..144 Hz) +
 * 128B CTA-861 extension (Colorimetry BT.2020 + HDR Static Metadata ST 2084 PQ ~1000/400/0.05 nits). */
static void make_hdr_vrr_edid(BYTE out[256])
{
    memset(out, 0, 256);
    static const BYTE hdr[8] = { 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00 };
    memcpy(out, hdr, 8);
    /* PNP "TTA", product 0x5A01 */
    WORD mfg = (WORD)((('T' - 64) << 10) | (('T' - 64) << 5) | ('A' - 64));
    out[8] = (BYTE)(mfg >> 8); out[9] = (BYTE)(mfg & 0xff);
    out[10] = 0x01; out[11] = 0x5A;
    out[16] = 1; out[17] = 36; out[18] = 1; out[19] = 4;
    out[20] = 0xB5; /* digital, 10-bit color depth (bits 6..4 = 3) */
    out[21] = 60; out[22] = 34; out[23] = 0x78; out[24] = 0x0a;
    /* BT.2020-ish chromaticity coordinates (10-bit * 1024): R(725,299), G(174,816), B(134,47), W(320,337) */
    out[25] = (BYTE)(((725 & 3) << 6) | ((299 & 3) << 4) | ((174 & 3) << 2) | (816 & 3));
    out[26] = (BYTE)(((134 & 3) << 6) | ((47 & 3) << 4) | ((320 & 3) << 2) | (337 & 3));
    out[27] = (BYTE)(725 >> 2); out[28] = (BYTE)(299 >> 2);
    out[29] = (BYTE)(174 >> 2); out[30] = (BYTE)(816 >> 2);
    out[31] = (BYTE)(134 >> 2); out[32] = (BYTE)(47 >> 2);
    out[33] = (BYTE)(320 >> 2); out[34] = (BYTE)(337 >> 2);
    for (int i = 38; i < 54; i++) out[i] = 1;
    /* Descriptor 0: 1920x1080 preferred timing */
    static const BYTE dtd[18] = { 0x02, 0x3a, 0x80, 0x18, 0x71, 0x38, 0x2d, 0x40, 0x58, 0x2c, 0x45, 0x00, 0x58, 0x54, 0x21, 0x00, 0x00, 0x1e };
    memcpy(out + 54, dtd, 18);
    /* Descriptor 1: Display Name */
    out[72] = 0; out[73] = 0; out[74] = 0; out[75] = 0xfc; out[76] = 0;
    memcpy(out + 77, "Titania HDR\n ", 13);
    /* Descriptor 2: Display Range Limits (0xFD): 48..144 Hz VRR */
    out[90] = 0; out[91] = 0; out[92] = 0; out[93] = 0xfd; out[94] = 0;
    out[95] = 48; out[96] = 144; out[97] = 30; out[98] = 220; out[99] = 60;
    out[100] = 0; out[101] = 0x0a;
    /* Descriptor 3: dummy */
    out[108] = 0; out[109] = 0; out[110] = 0; out[111] = 0x10;
    out[126] = 1; /* 1 CTA-861 extension block */
    BYTE sum = 0;
    for (int i = 0; i < 127; i++) sum = (BYTE)(sum + out[i]);
    out[127] = (BYTE)(0 - sum);

    /* CTA-861 extension block */
    BYTE *cta = out + 128;
    cta[0] = 0x02; cta[1] = 0x03; cta[2] = 15; cta[3] = 0x00;
    /* Colorimetry Data Block: tag=7, len=3 -> 0xE3, ext=0x05, BT2020RGB(0x80) */
    cta[4] = 0xE3; cta[5] = 0x05; cta[6] = 0x80; cta[7] = 0x00;
    /* HDR Static Metadata Data Block: tag=7, len=6 -> 0xE6, ext=0x06, eotf=0x05 (SDR+PQ), desc=0x01, max=138, fall=96, min=18 */
    cta[8] = 0xE6; cta[9] = 0x06; cta[10] = 0x05; cta[11] = 0x01; cta[12] = 138; cta[13] = 96; cta[14] = 18;
    sum = 0;
    for (int i = 0; i < 127; i++) sum = (BYTE)(sum + cta[i]);
    cta[127] = (BYTE)(0 - sum);
}

static void make_sdr_edid(BYTE out[128])
{
    memset(out, 0, 128);
    static const BYTE hdr[8] = { 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00 };
    memcpy(out, hdr, 8);
    WORD mfg = (WORD)((('T' - 64) << 10) | (('T' - 64) << 5) | ('B' - 64));
    out[8] = (BYTE)(mfg >> 8); out[9] = (BYTE)(mfg & 0xff);
    out[10] = 0x02; out[11] = 0x5A;
    out[16] = 1; out[17] = 36; out[18] = 1; out[19] = 4;
    out[20] = 0xA5; /* digital, 8-bit */
    out[21] = 52; out[22] = 29; out[23] = 0x78; out[24] = 0x0a;
    for (int i = 38; i < 54; i++) out[i] = 1;
    static const BYTE dtd[18] = { 0x02, 0x3a, 0x80, 0x18, 0x71, 0x38, 0x2d, 0x40, 0x58, 0x2c, 0x45, 0x00, 0x58, 0x54, 0x21, 0x00, 0x00, 0x1e };
    memcpy(out + 54, dtd, 18);
    out[72] = 0; out[73] = 0; out[74] = 0; out[75] = 0xfc; out[76] = 0;
    memcpy(out + 77, "Titania SDR\n ", 13);
    BYTE sum = 0;
    for (int i = 0; i < 127; i++) sum = (BYTE)(sum + out[i]);
    out[127] = (BYTE)(0 - sum);
}

static void make_malformed_cta_edid(BYTE out[256])
{
    make_sdr_edid(out);
    out[126] = 1; /* 1 CTA-861 extension block */
    BYTE sum = 0;
    for (int i = 0; i < 127; i++) sum = (BYTE)(sum + out[i]);
    out[127] = (BYTE)(0 - sum);

    /* CTA-861 extension with valid checksum but short/truncated & overflowing data blocks */
    BYTE *cta = out + 128;
    memset(cta, 0, 128);
    cta[0] = 0x02; cta[1] = 0x03; cta[2] = 10; cta[3] = 0x00;
    /* Extended tag claiming len=1 (too short for 0x05/0x06), followed by tag claiming 31 bytes past dtd */
    cta[4] = 0xE1; cta[5] = 0x06;
    cta[6] = 0xFF; cta[7] = 0x06; cta[8] = 0x05; cta[9] = 0x01;
    sum = 0;
    for (int i = 0; i < 127; i++) sum = (BYTE)(sum + cta[i]);
    cta[127] = (BYTE)(0 - sum);
}

static void test_hdr_edid_vrr(void)
{
    UINT32 np = 0, nm = 0;
    CHECK(GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_REFRESH_RATE_AWARE, &np, &nm) == ERROR_SUCCESS);
    CHECK(np == 3 && nm == 6);
    DISPLAYCONFIG_PATH_INFO pi[4];
    DISPLAYCONFIG_MODE_INFO mi[8];
    CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_REFRESH_RATE_AWARE, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS);
    CHECK(np == 3);
    /* Monitor 0: VRR=1, 144 Hz; Monitor 1: VRR=0, 60 Hz; Monitor 2: malformed CTA-861 EDID */
    CHECK(pi[0].targetInfo.refreshRate.Numerator == 144000 && pi[0].targetInfo.refreshRate.Denominator == 1000);
    CHECK((pi[0].flags & DISPLAYCONFIG_PATH_BOOST_REFRESH_RATE) != 0);
    CHECK(pi[1].targetInfo.refreshRate.Numerator == 60000 && pi[1].targetInfo.refreshRate.Denominator == 1000);
    CHECK((pi[1].flags & DISPLAYCONFIG_PATH_BOOST_REFRESH_RATE) == 0);

    LUID luid = pi[0].sourceInfo.adapterId;

    /* Monitor 0: CTA-861 HDR EDID -> supported, initially SDR, toggleable to HDR and WCG */
    DISPLAYCONFIG_GET_ADVANCED_COLOR_INFO ci = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO, sizeof ci, luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS);
    CHECK(ci.advancedColorSupported == 1 && ci.advancedColorEnabled == 0 && ci.bitsPerColorChannel == 8);

    DC_ADV_COLOR_INFO_2 ci2 = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)15, sizeof ci2, luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&ci2.header) == ERROR_SUCCESS);
    CHECK((ci2.value & 1u) != 0 && (ci2.value & 2u) == 0);         /* supported, not active */
    CHECK((ci2.value & 0x10u) != 0 && (ci2.value & 0x20u) == 0);   /* HDR supported, not enabled */
    CHECK((ci2.value & 0x40u) != 0 && ci2.activeColorMode == 0);   /* WCG supported, mode=SDR */

    /* Enable HDR via SET_HDR_STATE (type 16) */
    DC_SET_COLOR_STATE sh = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)16, sizeof sh, luid, 0 }, 1 };
    CHECK(DisplayConfigSetDeviceInfo(&sh.header) == ERROR_SUCCESS);
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS);
    CHECK(ci.advancedColorSupported == 1 && ci.advancedColorEnabled == 1 && ci.bitsPerColorChannel == 10);
    CHECK(DisplayConfigGetDeviceInfo(&ci2.header) == ERROR_SUCCESS);
    CHECK((ci2.value & 2u) != 0 && (ci2.value & 0x20u) != 0 && ci2.bitsPerColorChannel == 10 && ci2.activeColorMode == 2);

    /* Switch to WCG via SET_WCG_STATE (type 17) */
    DC_SET_COLOR_STATE sw = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)17, sizeof sw, luid, 0 }, 1 };
    CHECK(DisplayConfigSetDeviceInfo(&sw.header) == ERROR_SUCCESS);
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS);
    CHECK(ci.advancedColorEnabled == 1 && ci.wideColorEnforced == 1);
    CHECK(DisplayConfigGetDeviceInfo(&ci2.header) == ERROR_SUCCESS);
    CHECK(ci2.activeColorMode == 1 && (ci2.value & 0x80u) != 0);

    /* Disable back to SDR via SET_ADVANCED_COLOR_STATE (type 10) */
    DISPLAYCONFIG_SET_ADVANCED_COLOR_STATE sac = { { DISPLAYCONFIG_DEVICE_INFO_SET_ADVANCED_COLOR_STATE, sizeof sac, luid, 0 } };
    sac.enableAdvancedColor = 0;
    CHECK(DisplayConfigSetDeviceInfo(&sac.header) == ERROR_SUCCESS);
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS);
    CHECK(ci.advancedColorSupported == 1 && ci.advancedColorEnabled == 0 && ci.bitsPerColorChannel == 8);

    /* Monitor 1: SDR-only EDID -> refuses HDR enable with ERROR_NOT_SUPPORTED */
    ci.header.id = 1;
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS);
    CHECK(ci.advancedColorSupported == 0 && ci.advancedColorEnabled == 0 && ci.bitsPerColorChannel == 8);
    sh.header.id = 1; sh.value = 1;
    CHECK(DisplayConfigSetDeviceInfo(&sh.header) == ERROR_NOT_SUPPORTED);
    sh.value = 0;
    CHECK(DisplayConfigSetDeviceInfo(&sh.header) == ERROR_SUCCESS);

    /* Monitor 2: malformed/truncated CTA-861 EDID -> safe SDR fallback, no OOB read */
    ci.header.id = 2;
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS);
    CHECK(ci.advancedColorSupported == 0 && ci.advancedColorEnabled == 0 && ci.bitsPerColorChannel == 8);

    /* Probing & size validation on GET_ADVANCED_COLOR_INFO_2 */
    ci2.header.size = sizeof ci2 - 4;
    CHECK(DisplayConfigGetDeviceInfo(&ci2.header) == ERROR_INVALID_PARAMETER);
    CHECK(DisplayConfigGetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)(ULONG_PTR)0x1000) == ERROR_GEN_FAILURE);
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL);
    if (ro) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro, 4096, PAGE_READWRITE, &oldp));
        memcpy(ro, &ci, sizeof ci);
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));
        CHECK(DisplayConfigGetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)ro) == ERROR_GEN_FAILURE);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

static void test_hdr_env_and_dxgi(void)
{
    UINT32 np = 4, nm = 8;
    DISPLAYCONFIG_PATH_INFO pi[4];
    DISPLAYCONFIG_MODE_INFO mi[8];
    CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS && np >= 1);
    LUID luid = pi[0].sourceInfo.adapterId;

    DISPLAYCONFIG_GET_ADVANCED_COLOR_INFO ci = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO, sizeof ci, luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS);
    CHECK(ci.advancedColorSupported == 1 && ci.advancedColorEnabled == 1 && ci.bitsPerColorChannel == 10);

    DC_ADV_COLOR_INFO_2 ci2 = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)15, sizeof ci2, luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&ci2.header) == ERROR_SUCCESS);
    CHECK(ci2.activeColorMode == 2 && (ci2.value & 0x33u) == 0x33u && ci2.bitsPerColorChannel == 10);

    struct { DISPLAYCONFIG_DEVICE_INFO_HEADER header; ULONG level; } sdr = {
        { DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL, sizeof sdr, luid, 0 }, 0
    };
    CHECK(DisplayConfigGetDeviceInfo(&sdr.header) == ERROR_SUCCESS && sdr.level == 1000);

    /* Pin vkSetHdrMetadataEXT special handler: swapchainCount >= 2, count > 64, and bad-pointer probing (x64 & i386) */
    {
        HMODULE hvk = LoadLibraryA("vulkan-1.dll");
        if (hvk) {
            PFN_vkGetInstanceProcAddr pGipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(hvk, "vkGetInstanceProcAddr");
            PFN_vkCreateInstance pCI = (PFN_vkCreateInstance)GetProcAddress(hvk, "vkCreateInstance");
            PFN_vkDestroyInstance pDI = (PFN_vkDestroyInstance)GetProcAddress(hvk, "vkDestroyInstance");
            if (pGipa && pCI && pDI) {
                VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "p5a", 1, "p5a", 1, VK_API_VERSION_1_1 };
                VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
                VkInstance inst = VK_NULL_HANDLE;
                if (pCI(&ici, NULL, &inst) == VK_SUCCESS && inst) {
                    PFN_vkSetHdrMetadataEXT pSetHdr = (PFN_vkSetHdrMetadataEXT)pGipa(inst, "vkSetHdrMetadataEXT");
                    CHECK(pSetHdr != NULL);
                    if (pSetHdr) {
                        /* Guard-paged 2-element array: catches i386 vk32_in OOB or missing pointer probes */
                        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                        CHECK(pg != NULL);
                        if (pg) {
                            DWORD oldp = 0;
                            CHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
                            VkSwapchainKHR scs[2] = { VK_NULL_HANDLE, VK_NULL_HANDLE };
                            VkHdrMetadataEXT *mds = (VkHdrMetadataEXT *)(pg + 4096 - 2 * sizeof(VkHdrMetadataEXT));
                            memset(mds, 0, 2 * sizeof(VkHdrMetadataEXT));
                            mds[0].sType = mds[1].sType = VK_STRUCTURE_TYPE_HDR_METADATA_EXT;
                            mds[0].maxLuminance = 1000.0f; mds[1].maxLuminance = 600.0f;
                            /* Must not crash on count=0, count>64, bad pointers, or 2-element edge array */
                            pSetHdr(VK_NULL_HANDLE, 0, NULL, NULL);
                            pSetHdr(VK_NULL_HANDLE, 65, scs, mds);
                            pSetHdr(VK_NULL_HANDLE, 2, (const VkSwapchainKHR *)(ULONG_PTR)0x1000, mds);
                            pSetHdr(VK_NULL_HANDLE, 2, scs, (const VkHdrMetadataEXT *)(ULONG_PTR)0x1000);
                            pSetHdr(VK_NULL_HANDLE, 2, scs, mds);
                            VirtualFree(pg, 0, MEM_RELEASE);
                        }
                    }
                    pDI(inst, NULL);
                }
            }
            FreeLibrary(hvk);
        }
    }

    /* Pin DComp composition swapchain CheckColorSpaceSupport / SetColorSpace1 / SetHDRMetaData & probing */
    {
        HMODULE hdcomp = LoadLibraryA("dcomp.dll");
        HMODULE hd3d11 = LoadLibraryA("d3d11.dll");
        HMODULE hdxgi2 = LoadLibraryA("dxgi.dll");
        if (hdcomp && hd3d11 && hdxgi2) {
            typedef HRESULT (WINAPI *cdev_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
            typedef HRESULT (WINAPI *cf1_t)(REFIID, void **);
            cdev_t pD3D11CreateDevice = (cdev_t)GetProcAddress(hd3d11, "D3D11CreateDevice");
            cf1_t pCF1 = (cf1_t)GetProcAddress(hdxgi2, "CreateDXGIFactory1");
            if (pD3D11CreateDevice && pCF1) {
                ID3D11Device *dev = NULL;
                ID3D11DeviceContext *ctx = NULL;
                D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
                if (SUCCEEDED(pD3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev, NULL, &ctx)) && dev) {
                    IDXGIFactory2 *f2 = NULL;
                    if (SUCCEEDED(pCF1(&IID_IDXGIFactory2, (void **)&f2)) && f2) {
                        DXGI_SWAP_CHAIN_DESC1 sd;
                        memset(&sd, 0, sizeof sd);
                        sd.Width = 64; sd.Height = 64;
                        sd.Format = DXGI_FORMAT_R10G10B10A2_UNORM;
                        sd.SampleDesc.Count = 1;
                        sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
                        sd.BufferCount = 2;
                        sd.Scaling = DXGI_SCALING_STRETCH;
                        sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
                        sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
                        IDXGISwapChain1 *sc1 = NULL;
                        if (SUCCEEDED(IDXGIFactory2_CreateSwapChainForComposition(f2, (IUnknown *)dev, &sd, NULL, &sc1)) && sc1) {
                            IDXGISwapChain4 *sc4 = NULL;
                            CHECK(SUCCEEDED(IDXGISwapChain1_QueryInterface(sc1, &IID_IDXGISwapChain4, (void **)&sc4)) && sc4);
                            if (sc4) {
                                UINT sup = 0;
                                CHECK(IDXGISwapChain4_CheckColorSpaceSupport(sc4, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, &sup) == S_OK && (sup & 1u));
                                sup = 0;
                                CHECK(IDXGISwapChain4_CheckColorSpaceSupport(sc4, DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020, &sup) == S_OK && (sup & 1u));
                                CHECK(IDXGISwapChain4_CheckColorSpaceSupport(sc4, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, NULL) == E_INVALIDARG);
                                CHECK(IDXGISwapChain4_CheckColorSpaceSupport(sc4, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, (UINT *)(ULONG_PTR)0x1000) == E_INVALIDARG);
                                CHECK(IDXGISwapChain4_SetColorSpace1(sc4, DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020) == S_OK);
                                CHECK(IDXGISwapChain4_SetColorSpace1(sc4, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709) == S_OK);
                                CHECK(IDXGISwapChain4_SetColorSpace1(sc4, (DXGI_COLOR_SPACE_TYPE)999) == E_INVALIDARG);

                                DXGI_HDR_METADATA_HDR10 md;
                                memset(&md, 0, sizeof md);
                                md.MaxMasteringLuminance = 1000; md.MinMasteringLuminance = 50;
                                md.MaxContentLightLevel = 1000; md.MaxFrameAverageLightLevel = 400;
                                CHECK(IDXGISwapChain4_SetHDRMetaData(sc4, DXGI_HDR_METADATA_TYPE_HDR10, sizeof md, &md) == S_OK);
                                CHECK(IDXGISwapChain4_SetHDRMetaData(sc4, DXGI_HDR_METADATA_TYPE_NONE, 0, NULL) == S_OK);
                                CHECK(IDXGISwapChain4_SetHDRMetaData(sc4, DXGI_HDR_METADATA_TYPE_NONE, 4, &md) == E_INVALIDARG);
                                CHECK(IDXGISwapChain4_SetHDRMetaData(sc4, DXGI_HDR_METADATA_TYPE_HDR10, 20, &md) == E_INVALIDARG);
                                CHECK(IDXGISwapChain4_SetHDRMetaData(sc4, DXGI_HDR_METADATA_TYPE_HDR10, sizeof md, (void *)(ULONG_PTR)0x1000) == E_INVALIDARG);
                                IDXGISwapChain4_Release(sc4);
                            }
                            IDXGISwapChain1_Release(sc1);
                        }
                        IDXGIFactory2_Release(f2);
                    }
                    if (ctx) ID3D11DeviceContext_Release(ctx);
                    ID3D11Device_Release(dev);
                }
            }
        }
        if (hdxgi2) FreeLibrary(hdxgi2);
        if (hd3d11) FreeLibrary(hd3d11);
        if (hdcomp) FreeLibrary(hdcomp);
    }

    /* DXGI checks (when dxgi.dll is installed in prefix/deps) */
    HMODULE hdxgi = LoadLibraryA("dxgi.dll");
    if (hdxgi) {
        typedef HRESULT (WINAPI *cf1_t)(REFIID, void **);
        cf1_t pCF1 = (cf1_t)GetProcAddress(hdxgi, "CreateDXGIFactory1");
        if (pCF1) {
            IDXGIFactory5 *f5 = NULL;
            HRESULT hr = pCF1(&IID_IDXGIFactory5, (void **)&f5);
            if (SUCCEEDED(hr) && f5) {
                BOOL tearing = FALSE;
                CHECK(IDXGIFactory5_CheckFeatureSupport(f5, DXGI_FEATURE_PRESENT_ALLOW_TEARING, &tearing, sizeof tearing) == S_OK);
                CHECK(FAILED(IDXGIFactory5_CheckFeatureSupport(f5, DXGI_FEATURE_PRESENT_ALLOW_TEARING, &tearing, 1)));
                CHECK(FAILED(IDXGIFactory5_CheckFeatureSupport(f5, (DXGI_FEATURE)999, &tearing, sizeof tearing)));

                IDXGIAdapter1 *ad = NULL;
                if (SUCCEEDED(IDXGIFactory5_EnumAdapters1(f5, 0, &ad)) && ad) {
                    IDXGIOutput *out0 = NULL;
                    if (SUCCEEDED(IDXGIAdapter1_EnumOutputs(ad, 0, &out0)) && out0) {
                        IDXGIOutput6 *o6 = NULL;
                        if (SUCCEEDED(IDXGIOutput_QueryInterface(out0, &IID_IDXGIOutput6, (void **)&o6)) && o6) {
                            DXGI_OUTPUT_DESC1 d1;
                            memset(&d1, 0, sizeof d1);
                            CHECK(IDXGIOutput6_GetDesc1(o6, &d1) == S_OK);
                            CHECK(d1.BitsPerColor >= 8);
                            CHECK(d1.RedPrimary[0] > 0.1f && d1.WhitePoint[0] > 0.1f);
                            CHECK(d1.MaxLuminance >= d1.MinLuminance);
                            IDXGIOutput6_Release(o6);
                        }
                        IDXGIOutput_Release(out0);
                    }
                    IDXGIAdapter1_Release(ad);
                }
                IDXGIFactory5_Release(f5);
            }
        }
        FreeLibrary(hdxgi);
    }
}

/* ---- Mixed-DPI Multi-Monitor Fractional Scaling & WM_DPICHANGED ---- */
typedef struct {
    HMONITOR hmon;
    RECT rc;
} MonEntry;

static MonEntry g_mons[8];
static int g_nmon = 0;

static BOOL CALLBACK mon_cb(HMONITOR h, HDC dc, LPRECT r, LPARAM lp)
{
    (void)dc; (void)lp;
    if (g_nmon < 8) {
        g_mons[g_nmon].hmon = h;
        g_mons[g_nmon].rc = *r;
        g_nmon++;
    }
    return TRUE;
}

static int g_dpichanged_count = 0;
static UINT g_dpichanged_x = 0, g_dpichanged_y = 0;
static RECT g_dpichanged_rect;
static int g_child_before = 0, g_child_after = 0;
static int g_unaware_dpichanged = 0;

static LRESULT CALLBACK dpi_win_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DPICHANGED) {
        const RECT *sug = (const RECT *)lp;
        g_dpichanged_count++;
        g_dpichanged_x = LOWORD(wp);
        g_dpichanged_y = HIWORD(wp);
        if (sug) {
            g_dpichanged_rect = *sug;
            /* Standard Win32 handler pattern: apply suggested rect (must not trigger re-entrant loop!) */
            SetWindowPos(h, NULL, sug->left, sug->top, sug->right - sug->left, sug->bottom - sug->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK child_dpi_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DPICHANGED_BEFOREPARENT) g_child_before++;
    else if (m == WM_DPICHANGED_AFTERPARENT) g_child_after++;
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK unaware_win_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DPICHANGED) g_unaware_dpichanged++;
    return DefWindowProcW(h, m, wp, lp);
}

static void test_mixed_dpi_multimon(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(u32 && shc);

    BOOL (WINAPI *pGetDpiForMonitorInternal)(HMONITOR, UINT, UINT *, UINT *) = (void *)GetProcAddress(u32, "GetDpiForMonitorInternal");
    BOOL (WINAPI *pGetProcessDpiAwarenessInternal)(HANDLE, int *) = (void *)GetProcAddress(u32, "GetProcessDpiAwarenessInternal");
    UINT (WINAPI *pGetSystemDpiForProcess)(HANDLE) = (void *)GetProcAddress(u32, "GetSystemDpiForProcess");
    BOOL (WINAPI *pLogToPhys)(HWND, POINT *) = (void *)GetProcAddress(u32, "LogicalToPhysicalPointForPerMonitorDPI");
    BOOL (WINAPI *pPhysToLog)(HWND, POINT *) = (void *)GetProcAddress(u32, "PhysicalToLogicalPointForPerMonitorDPI");
    HRESULT (WINAPI *pGetDpiForMonitor)(HMONITOR, int, UINT *, UINT *) = (void *)GetProcAddress(shc, "GetDpiForMonitor");
    HRESULT (WINAPI *pGetScaleFactorForMonitor)(HMONITOR, int *) = (void *)GetProcAddress(shc, "GetScaleFactorForMonitor");
    CHECK(pGetDpiForMonitorInternal && pGetProcessDpiAwarenessInternal && pGetSystemDpiForProcess &&
          pLogToPhys && pPhysToLog && pGetDpiForMonitor && pGetScaleFactorForMonitor);

    CHECK(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    CHECK(AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    CHECK(pGetSystemDpiForProcess(NULL) == 96);

    /* Enumerate 5 mixed-DPI monitors: 100%, 125%, 150%, 175%, 200% */
    g_nmon = 0;
    CHECK(EnumDisplayMonitors(NULL, NULL, mon_cb, 0));
    CHECK(g_nmon == 5);

    static const UINT exp_dpi[5]   = { 96, 120, 144, 168, 192 };
    static const int  exp_scale[5] = { 100, 125, 150, 175, 200 };
    static const LONG exp_w[5]     = { 1920, 2560, 3840, 2560, 3840 };
    static const LONG exp_h[5]     = { 1080, 1440, 2160, 1440, 2160 };

    LONG cur_x = 0;
    for (int i = 0; i < 5; i++) {
        MONITORINFOEXW mi = { sizeof mi };
        CHECK(GetMonitorInfoW(g_mons[i].hmon, (MONITORINFO *)&mi));
        CHECK(mi.rcMonitor.left == cur_x && mi.rcMonitor.top == 0);
        CHECK(mi.rcMonitor.right - mi.rcMonitor.left == exp_w[i]);
        CHECK(mi.rcMonitor.bottom - mi.rcMonitor.top == exp_h[i]);
        cur_x += exp_w[i];

        UINT dx = 0, dy = 0;
        CHECK(pGetDpiForMonitor(g_mons[i].hmon, 0, &dx, &dy) == S_OK);
        CHECK(dx == exp_dpi[i] && dy == exp_dpi[i]);

        int sf = 0;
        CHECK(pGetScaleFactorForMonitor(g_mons[i].hmon, &sf) == S_OK && sf == exp_scale[i]);
    }

    /* Bad-pointer probing on DPI APIs (must fail cleanly without crashing) */
    {
        UINT dx = 0;
        void *bad = (void *)(ULONG_PTR)0x1000;
        void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        CHECK(ro != NULL);
        SetLastError(0xdeadbeef);
        CHECK(!pGetDpiForMonitorInternal(g_mons[0].hmon, 0, (UINT *)bad, &dx) && GetLastError() == ERROR_INVALID_ADDRESS);
        CHECK(FAILED(pGetDpiForMonitor(g_mons[0].hmon, 0, &dx, (UINT *)bad)));
        CHECK(FAILED(pGetScaleFactorForMonitor(g_mons[0].hmon, (int *)bad)));
        CHECK(!pGetProcessDpiAwarenessInternal(NULL, (int *)bad));
        if (ro) {
            CHECK(!pGetDpiForMonitorInternal(g_mons[0].hmon, 0, (UINT *)ro, &dx) && GetLastError() == ERROR_INVALID_ADDRESS);
            CHECK(FAILED(pGetScaleFactorForMonitor(g_mons[0].hmon, (int *)ro)));
            CHECK(!pGetProcessDpiAwarenessInternal(NULL, (int *)ro));
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    /* AdjustWindowRectExForDpi exact fractional-DPI parity (96/120/144/168/192) */
    for (int i = 0; i < 5; i++) {
        UINT dpi = exp_dpi[i];
        RECT r = { 0, 0, 400, 300 };
        CHECK(AdjustWindowRectExForDpi(&r, WS_OVERLAPPEDWINDOW, TRUE, 0, dpi));
        int sb = MulDiv(1, (int)dpi, 96);
        int pad = MulDiv(4, (int)dpi, 96);
        int border = 2 + sb + pad + 1; /* toplevel_border for WS_OVERLAPPEDWINDOW (Vista+) */
        int cap = MulDiv(22, (int)dpi, 96) + 1;
        int menu = MulDiv(19, (int)dpi, 96) + 1;
        CHECK(r.left == -border && r.right == 400 + border && r.bottom == 300 + border);
        CHECK(r.top == -(border + cap + menu));
    }

    /* Register classes & test WM_DPICHANGED + child before/after + logical<->physical points */
    WNDCLASSW wc = { 0, dpi_win_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"P5aDpiWin" };
    WNDCLASSW wcc = { 0, child_dpi_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"P5aDpiChild" };
    WNDCLASSW wcu = { 0, unaware_win_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"P5aUnawareWin" };
    CHECK(RegisterClassW(&wc) && RegisterClassW(&wcc) && RegisterClassW(&wcu));

    HWND hwnd = CreateWindowW(L"P5aDpiWin", L"pm", WS_POPUP, 100, 100, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL);
    HWND child = CreateWindowW(L"P5aDpiChild", L"c", WS_CHILD, 10, 10, 50, 30, hwnd, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(child != NULL);
    CHECK(GetDpiForWindow(hwnd) == 96 && GetDpiForWindow(child) == 96);

    /* Create an UNAWARE window on monitor 0: must never get WM_DPICHANGED */
    DPI_AWARENESS_CONTEXT saved_ctx = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    HWND hunaware = CreateWindowW(L"P5aUnawareWin", L"un", WS_POPUP, 50, 50, 160, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetThreadDpiAwarenessContext(saved_ctx);
    CHECK(hunaware != NULL && GetDpiForWindow(hunaware) == 96);

    /* Move PMv2 window across monitors 1 (125%) -> 2 (150%) -> 3 (175%) -> 4 (200%) -> 0 (100%) */
    static const int seq[5] = { 1, 2, 3, 4, 0 };
    UINT prev_dpi = 96;
    for (int s = 0; s < 5; s++) {
        int mi = seq[s];
        RECT wr_before;
        CHECK(GetWindowRect(hwnd, &wr_before));
        LONG old_w = wr_before.right - wr_before.left;
        LONG old_h = wr_before.bottom - wr_before.top;
        LONG dst_x = g_mons[mi].rc.left + 80;
        LONG dst_y = g_mons[mi].rc.top + 60;

        g_dpichanged_count = 0; g_dpichanged_x = 0; g_dpichanged_y = 0;
        g_child_before = 0; g_child_after = 0;
        CHECK(SetWindowPos(hwnd, NULL, dst_x, dst_y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));

        CHECK(g_dpichanged_count == 1);
        CHECK(g_dpichanged_x == exp_dpi[mi] && g_dpichanged_y == exp_dpi[mi]);
        CHECK(g_child_before == 1 && g_child_after == 1);
        CHECK(g_dpichanged_rect.left == dst_x && g_dpichanged_rect.top == dst_y);
        CHECK(g_dpichanged_rect.right - g_dpichanged_rect.left == MulDiv((int)old_w, (int)exp_dpi[mi], (int)prev_dpi));
        CHECK(g_dpichanged_rect.bottom - g_dpichanged_rect.top == MulDiv((int)old_h, (int)exp_dpi[mi], (int)prev_dpi));
        CHECK(GetDpiForWindow(hwnd) == exp_dpi[mi]);
        CHECK(GetDpiForWindow(child) == exp_dpi[mi]);

        /* Move within the same monitor: must NOT fire WM_DPICHANGED */
        g_dpichanged_count = 0;
        CHECK(SetWindowPos(hwnd, NULL, dst_x + 16, dst_y + 16, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));
        CHECK(g_dpichanged_count == 0);

        /* Logical <-> Physical points in PMv2 context (exact identity) */
        RECT wr;
        CHECK(GetWindowRect(hwnd, &wr));
        POINT pt = { wr.left + 20, wr.top + 20 };
        CHECK(pLogToPhys(hwnd, &pt) && pt.x == wr.left + 20 && pt.y == wr.top + 20);
        CHECK(pPhysToLog(hwnd, &pt) && pt.x == wr.left + 20 && pt.y == wr.top + 20);

        /* Logical <-> Physical points on UNAWARE window positioned on fractional-scaled monitor */
        DPI_AWARENESS_CONTEXT prev = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
        LONG mleft = g_mons[mi].rc.left, mtop = g_mons[mi].rc.top;
        CHECK(SetWindowPos(hunaware, NULL, mleft + 40, mtop + 40, 200, 120, SWP_NOZORDER | SWP_NOACTIVATE));
        POINT lpt = { mleft + 80, mtop + 80 };
        POINT expect_phys = {
            mleft + MulDiv(80, (int)exp_dpi[mi], 96),
            mtop + MulDiv(80, (int)exp_dpi[mi], 96)
        };
        CHECK(pLogToPhys(hunaware, &lpt) && lpt.x == expect_phys.x && lpt.y == expect_phys.y);
        CHECK(pPhysToLog(hunaware, &lpt) && lpt.x == mleft + 80 && lpt.y == mtop + 80);
        SetThreadDpiAwarenessContext(prev);

        prev_dpi = exp_dpi[mi];
    }

    /* Bad-pointer probing on LogicalToPhysicalPointForPerMonitorDPI / PhysicalToLogicalPointForPerMonitorDPI */
    {
        POINT *bad = (POINT *)(ULONG_PTR)0x1000;
        CHECK(!pLogToPhys(hwnd, NULL));
        CHECK(!pLogToPhys(hwnd, bad));
        CHECK(!pPhysToLog(hwnd, bad));
        void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        if (ro) {
            CHECK(!pLogToPhys(hwnd, (POINT *)ro));
            CHECK(!pPhysToLog(hwnd, (POINT *)ro));
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    /* Unaware window moved across monitors: 0 WM_DPICHANGED, always 96 DPI */
    g_unaware_dpichanged = 0;
    CHECK(SetWindowPos(hunaware, NULL, g_mons[2].rc.left + 40, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(g_unaware_dpichanged == 0 && GetDpiForWindow(hunaware) == 96);

    DestroyWindow(hunaware);
    DestroyWindow(child);
    DestroyWindow(hwnd);
}

static void setup_synthetic_drm(const char *win_root)
{
    char p[384];
    CreateDirectoryA(win_root, NULL);
    snprintf(p, sizeof p, "%s\\card0", win_root); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\card0\\device", win_root); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\card0\\device\\vendor", win_root); write_file_bytes(p, "0x1234\n", 7);
    snprintf(p, sizeof p, "%s\\card0\\device\\device", win_root); write_file_bytes(p, "0x1111\n", 7);
    snprintf(p, sizeof p, "%s\\card0\\device\\subsystem_vendor", win_root); write_file_bytes(p, "0x1af4\n", 7);
    snprintf(p, sizeof p, "%s\\card0\\device\\subsystem_device", win_root); write_file_bytes(p, "0x1100\n", 7);
    snprintf(p, sizeof p, "%s\\card0\\device\\revision", win_root); write_file_bytes(p, "0x02\n", 5);
    snprintf(p, sizeof p, "%s\\card0\\device\\class", win_root); write_file_bytes(p, "0x030000\n", 9);

    BYTE edid_hdr[256], edid_sdr[128], edid_bad[256];
    make_hdr_vrr_edid(edid_hdr);
    make_sdr_edid(edid_sdr);
    make_malformed_cta_edid(edid_bad);

    snprintf(p, sizeof p, "%s\\card0-HEADLESS-1", win_root); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-1\\edid", win_root); write_file_bytes(p, edid_hdr, sizeof edid_hdr);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-1\\vrr_capable", win_root); write_file_bytes(p, "1\n", 2);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-1\\status", win_root); write_file_bytes(p, "connected\n", 10);

    snprintf(p, sizeof p, "%s\\card0-HEADLESS-2", win_root); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-2\\edid", win_root); write_file_bytes(p, edid_sdr, sizeof edid_sdr);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-2\\vrr_capable", win_root); write_file_bytes(p, "0\n", 2);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-2\\status", win_root); write_file_bytes(p, "connected\n", 10);

    snprintf(p, sizeof p, "%s\\card0-HEADLESS-3", win_root); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-3\\edid", win_root); write_file_bytes(p, edid_bad, sizeof edid_bad);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-3\\vrr_capable", win_root); write_file_bytes(p, "0\n", 2);
    snprintf(p, sizeof p, "%s\\card0-HEADLESS-3\\status", win_root); write_file_bytes(p, "connected\n", 10);
}

static void test_standalone_default(void)
{
    /* Standalone sanity without env overrides: SDR DisplayConfig + probing + DXGI tearing/GetDesc1 + DPI */
    UINT32 np = 4, nm = 8;
    DISPLAYCONFIG_PATH_INFO pi[4];
    DISPLAYCONFIG_MODE_INFO mi[8];
    CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_REFRESH_RATE_AWARE, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS && np >= 1);
    LUID luid = pi[0].sourceInfo.adapterId;
    DISPLAYCONFIG_GET_ADVANCED_COLOR_INFO ci = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO, sizeof ci, luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS && ci.bitsPerColorChannel >= 8);
    DC_ADV_COLOR_INFO_2 ci2 = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)15, sizeof ci2, luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&ci2.header) == ERROR_SUCCESS && ci2.bitsPerColorChannel >= 8);
    CHECK(DisplayConfigGetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)(ULONG_PTR)0x1000) == ERROR_GEN_FAILURE);

    HMODULE hdxgi = LoadLibraryA("dxgi.dll");
    if (hdxgi) {
        typedef HRESULT (WINAPI *cf1_t)(REFIID, void **);
        cf1_t pCF1 = (cf1_t)GetProcAddress(hdxgi, "CreateDXGIFactory1");
        if (pCF1) {
            IDXGIFactory5 *f5 = NULL;
            if (SUCCEEDED(pCF1(&IID_IDXGIFactory5, (void **)&f5)) && f5) {
                BOOL tearing = FALSE;
                CHECK(IDXGIFactory5_CheckFeatureSupport(f5, DXGI_FEATURE_PRESENT_ALLOW_TEARING, &tearing, sizeof tearing) == S_OK);
                CHECK(FAILED(IDXGIFactory5_CheckFeatureSupport(f5, DXGI_FEATURE_PRESENT_ALLOW_TEARING, &tearing, 1)));
                IDXGIAdapter1 *ad = NULL;
                if (SUCCEEDED(IDXGIFactory5_EnumAdapters1(f5, 0, &ad)) && ad) {
                    IDXGIOutput *out0 = NULL;
                    if (SUCCEEDED(IDXGIAdapter1_EnumOutputs(ad, 0, &out0)) && out0) {
                        IDXGIOutput6 *o6 = NULL;
                        if (SUCCEEDED(IDXGIOutput_QueryInterface(out0, &IID_IDXGIOutput6, (void **)&o6)) && o6) {
                            DXGI_OUTPUT_DESC1 d1;
                            memset(&d1, 0, sizeof d1);
                            CHECK(IDXGIOutput6_GetDesc1(o6, &d1) == S_OK && d1.BitsPerColor >= 8);
                            IDXGIOutput6_Release(o6);
                        }
                        IDXGIOutput_Release(out0);
                    }
                    IDXGIAdapter1_Release(ad);
                }
                IDXGIFactory5_Release(f5);
            }
        }
        FreeLibrary(hdxgi);
    }

    CHECK(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    CHECK(AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    RECT r = { 0, 0, 400, 300 };
    CHECK(AdjustWindowRectExForDpi(&r, WS_OVERLAPPEDWINDOW, TRUE, 0, 144));
    CHECK(r.left == -(2 + MulDiv(1, 144, 96) + MulDiv(4, 144, 96) + 1));
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--setup-drm")) {
        setup_synthetic_drm(argv[2]);
        return fails ? 1 : 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "--mode")) {
        if (!strcmp(argv[2], "hdr-edid")) test_hdr_edid_vrr();
        else if (!strcmp(argv[2], "hdr-env")) test_hdr_env_and_dxgi();
        else if (!strcmp(argv[2], "mixed-dpi")) test_mixed_dpi_multimon();
        else { printf("unknown mode %s\n", argv[2]); return 2; }
        if (!fails) printf("TEST_P5A_MODE_%s OK\n", argv[2]);
        else printf("TEST_P5A_MODE_%s FAILED (%d)\n", argv[2], fails);
        return fails ? 1 : 0;
    }

    test_standalone_default();
    if (!fails) printf("TEST_P5A_WAYLAND_HDR_VRR_DPI_1440 OK\n");
    else printf("TEST_P5A_WAYLAND_HDR_VRR_DPI_1440 FAILED (%d)\n", fails);
    return fails ? 1 : 0;
}
