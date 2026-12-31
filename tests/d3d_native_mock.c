/* Mock native-host vkd3d-proton .so for tests/test_d3d_native_bridge_1440.c (pure C99). */
#define _GNU_SOURCE
#include "titania_d3d_host.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
#  define MOCK_WINAPI __attribute__((ms_abi))
#elif defined(__i386__)
#  define MOCK_WINAPI __attribute__((stdcall))
#else
#  define MOCK_WINAPI
#endif

static struct tt_d3d_host_api g_api;
static int g_inited;

static MOCK_WINAPI int mock_com_method0(void *self)
{
    (void)self;
    return 0x1111;
}

static MOCK_WINAPI int mock_com_method1(void *self)
{
    (void)self;
    return 0x2222;
}

/* Placed in .data.rel.ro when linked with -Wl,-z,relro,-z,now (pointer relocations in const array). */
static void *const g_mock_vtbl[4] = {
    (void *)mock_com_method0,
    (void *)mock_com_method1,
    NULL,
    NULL,
};

struct mock_com_obj {
    void *const *lpVtbl;
    uint32_t magic;
};

static struct mock_com_obj g_mock_obj = { g_mock_vtbl, 0xD3D12001u };

/* Mock IDXGIFactory2 for verifying dcomp.cpp native COM vtable hooks (.data.rel.ro). */
static MOCK_WINAPI int32_t mock_fac_qi(void *self, const void *iid, void **out)
{
    (void)self;
    (void)iid;
    if (out) *out = NULL;
    return (int32_t)0x80004002u; /* E_NOINTERFACE */
}

static MOCK_WINAPI uint32_t mock_fac_addref_rel(void *self)
{
    (void)self;
    return 1u;
}

static MOCK_WINAPI int32_t mock_fac_create_sc_comp(void *self, void *dev, const void *desc, void *restrict_out, void **out)
{
    (void)self; (void)dev; (void)desc; (void)restrict_out;
    if (out) *out = NULL;
    return (int32_t)0x80004001u; /* E_NOTIMPL (replaced by dcomp.cpp hook) */
}

static void *const g_mock_fac_vtbl[25] = {
    [0]  = (void *)mock_fac_qi,
    [1]  = (void *)mock_fac_addref_rel,
    [2]  = (void *)mock_fac_addref_rel,
    [24] = (void *)mock_fac_create_sc_comp,
};

static struct mock_com_obj g_mock_fac_obj = { g_mock_fac_vtbl, 0xD3D11F02u };

__attribute__((visibility("default")))
int tt_dxvk_init(const struct tt_d3d_host_api *api)
{
    if (!api || api->abi_version != TT_D3D_HOST_ABI_VERSION || api->struct_size < sizeof(*api))
        return -2;
    g_api = *api;
    g_inited = 1;
    return 0;
}

__attribute__((visibility("default")))
MOCK_WINAPI int32_t CreateDXGIFactory1(const void *riid, void **ppFactory)
{
    (void)riid;
    if (!g_inited || !ppFactory) return (int32_t)0x80070057u;
    *ppFactory = &g_mock_fac_obj;
    return 0;
}

__attribute__((visibility("default")))
int tt_vkd3d_init(const struct tt_d3d_host_api *api)
{
    const char *fail = getenv("TT_MOCK_FAIL_ABI");
    if (fail && strcmp(fail, "1") == 0)
        return -1;
    if (!api || api->abi_version != TT_D3D_HOST_ABI_VERSION || api->struct_size < sizeof(*api))
        return -2;
    g_api = *api;
    g_inited = 1;
    return 0;
}

__attribute__((visibility("default")))
MOCK_WINAPI int32_t D3D12CreateDevice(void *pAdapter, uint32_t minFeatureLevel, const void *riid, void **ppDevice)
{
    (void)minFeatureLevel;
    (void)riid;
    if (!g_inited) return (int32_t)0x8000FFFFu;
    if (!g_api.vk_host_gipa || !g_api.vk_host_gdpa || !g_api.vk_guest_gipa_winapi)
        return (int32_t)0x80000001u;
    if (!g_api.create_hwnd_surface || !g_api.get_exe_name || !g_api.get_env ||
        !g_api.set_event || !g_api.create_semaphore || !g_api.release_semaphore ||
        !g_api.close_handle || !g_api.duplicate_handle || !g_api.d3dkmt_share_fd ||
        !g_api.d3dkmt_open_fd || !g_api.d3dkmt_release_kmt)
        return (int32_t)0x80000002u;

    /* 1. Verify get_exe_name returns Windows .exe basename. */
    char exe[256] = { 0 };
    if (!g_api.get_exe_name(exe, sizeof exe) || strcasecmp(exe, "test_d3d_native_bridge_1440.exe") != 0)
        return (int32_t)0x80000003u;

    /* 2. Verify get_env reads BOTH Win32 SetEnvironmentVariable AND Linux host env. */
    char ebuf[128] = { 0 };
    if (!g_api.get_env("TT_NATIVE_BRIDGE_WIN_ENV", ebuf, sizeof ebuf) || strcmp(ebuf, "win_ok_1440") != 0)
        return (int32_t)0x80000004u;
    ebuf[0] = 0;
    if (!g_api.get_env("TT_NATIVE_BRIDGE_HOST_ENV", ebuf, sizeof ebuf) || strcmp(ebuf, "host_ok_1440") != 0)
        return (int32_t)0x80000005u;

    /* 3. Verify Win32 handle callbacks: duplicate/close without invalidating original, signal Event, Semaphore. */
    if (pAdapter) {
        void *evDup = g_api.duplicate_handle(pAdapter, 0x00100000u);
        if (!evDup || evDup == pAdapter) return (int32_t)0x80000010u;
        g_api.close_handle(evDup);
        g_api.set_event(pAdapter);
    }
    void *hSem = g_api.create_semaphore(0, 4);
    if (!hSem) return (int32_t)0x80000006u;
    void *hSemDup = g_api.duplicate_handle(hSem, 0x00100000u);
    if (!hSemDup || hSemDup == hSem) {
        g_api.close_handle(hSem);
        return (int32_t)0x80000011u;
    }
    g_api.close_handle(hSemDup);
    if (g_api.duplicate_handle(hSemDup, 0) != NULL) {
        g_api.close_handle(hSem);
        return (int32_t)0x80000012u;
    }
    void *hSemSame = g_api.duplicate_handle(hSem, 0);
    if (!hSemSame || hSemSame == hSem) {
        g_api.close_handle(hSem);
        return (int32_t)0x80000013u;
    }
    g_api.close_handle(hSemSame);
    if (g_api.duplicate_handle(NULL, 0) != NULL ||
        g_api.duplicate_handle((void *)(uintptr_t)0xDEADBEE0u, 0) != NULL) {
        g_api.close_handle(hSem);
        return (int32_t)0x80000014u;
    }
    g_api.release_semaphore(hSem, 2);
    g_api.close_handle(hSem);

    /* 4. Verify D3DKMT FD + metadata share/open round-trip. */
    int mfd = memfd_create("tt_d3d_mock", MFD_CLOEXEC);
    if (mfd < 0) return (int32_t)0x80000007u;
    const char payload[] = "FD_OK_1440";
    if (write(mfd, payload, sizeof payload) != (ssize_t)sizeof payload) {
        close(mfd);
        return (int32_t)0x80000008u;
    }
    const char meta_in[] = "META_1440";
    void *nt_h = NULL;
    if (g_api.d3dkmt_share_fd(mfd, TT_D3D_SHARE_MEM_NT, meta_in, sizeof meta_in, &nt_h) != 0 || !nt_h) {
        close(mfd);
        return (int32_t)0x80000009u;
    }
    close(mfd);
    char meta_out[32] = { 0 };
    size_t meta_sz = sizeof meta_out;
    int opened = g_api.d3dkmt_open_fd(nt_h, meta_out, &meta_sz);
    g_api.close_handle(nt_h);
    if (opened < 0 || meta_sz != sizeof meta_in || memcmp(meta_out, meta_in, sizeof meta_in) != 0) {
        if (opened >= 0) close(opened);
        return (int32_t)0x8000000Au;
    }
    char rbuf[32] = { 0 };
    ssize_t rn = pread(opened, rbuf, sizeof payload, 0);
    close(opened);
    if (rn != (ssize_t)sizeof payload || memcmp(rbuf, payload, sizeof payload) != 0)
        return (int32_t)0x8000000Bu;

    /* 5. Verify D3DKMT global KMT share/open + d3dkmt_release_kmt cleanup (review #4463 item 8). */
    int kfd = memfd_create("tt_d3d_kmt", MFD_CLOEXEC);
    if (kfd < 0) return (int32_t)0x8000000Cu;
    void *kmt_h = NULL;
    if (g_api.d3dkmt_share_fd(kfd, TT_D3D_SHARE_MEM_KMT, meta_in, sizeof meta_in, &kmt_h) != 0 || !kmt_h) {
        close(kfd);
        return (int32_t)0x8000000Du;
    }
    close(kfd);
    meta_sz = sizeof meta_out;
    memset(meta_out, 0, sizeof meta_out);
    int kopened = g_api.d3dkmt_open_fd(kmt_h, meta_out, &meta_sz);
    if (kopened < 0 || meta_sz != sizeof meta_in || memcmp(meta_out, meta_in, sizeof meta_in) != 0) {
        if (kopened >= 0) close(kopened);
        g_api.d3dkmt_release_kmt(kmt_h);
        return (int32_t)0x8000000Eu;
    }
    close(kopened);
    g_api.d3dkmt_release_kmt(kmt_h);
    int after_rel = g_api.d3dkmt_open_fd(kmt_h, NULL, NULL);
    if (after_rel >= 0) {
        close(after_rel);
        return (int32_t)0x8000000Fu;
    }

    /* 6. Verify host Vulkan calibrated-timestamp QPC intercepts (pure SysV) when host ICD supports them. */
    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)g_api.vk_host_gipa(VK_NULL_HANDLE, "vkCreateInstance");
    if (pCreateInst) {
        VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "mock", 1, "vkd3d", 1, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
        VkInstance inst = VK_NULL_HANDLE;
        if (pCreateInst(&ici, NULL, &inst) == VK_SUCCESS && inst) {
            PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)g_api.vk_host_gipa(inst, "vkDestroyInstance");
            PFN_vkEnumeratePhysicalDevices pEnumPd = (PFN_vkEnumeratePhysicalDevices)g_api.vk_host_gipa(inst, "vkEnumeratePhysicalDevices");
            PFN_vkEnumerateDeviceExtensionProperties pEnumExt = (PFN_vkEnumerateDeviceExtensionProperties)g_api.vk_host_gipa(inst, "vkEnumerateDeviceExtensionProperties");
            PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)g_api.vk_host_gipa(inst, "vkCreateDevice");
            PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)g_api.vk_host_gipa(inst, "vkDestroyDevice");
            uint32_t pd_n = 0;
            VkPhysicalDevice pds[8];
            if (pEnumPd && pEnumExt && pCreateDev && pDestroyDev &&
                pEnumPd(inst, &pd_n, NULL) == VK_SUCCESS && pd_n > 0) {
                if (pd_n > 8) pd_n = 8;
                if (pEnumPd(inst, &pd_n, pds) >= 0 && pd_n > 0) {
                    const char *cal_ext = NULL;
                    VkPhysicalDevice chosen = VK_NULL_HANDLE;
                    for (uint32_t i = 0; i < pd_n && !cal_ext; i++) {
                        uint32_t en = 0;
                        if (pEnumExt(pds[i], NULL, &en, NULL) != VK_SUCCESS || !en) continue;
                        VkExtensionProperties *ep = (VkExtensionProperties *)calloc(en, sizeof(*ep));
                        if (!ep) continue;
                        if (pEnumExt(pds[i], NULL, &en, ep) >= 0) {
                            for (uint32_t j = 0; j < en; j++) {
                                if (strcmp(ep[j].extensionName, "VK_KHR_calibrated_timestamps") == 0) {
                                    cal_ext = "VK_KHR_calibrated_timestamps";
                                    chosen = pds[i];
                                    break;
                                }
                                if (strcmp(ep[j].extensionName, "VK_EXT_calibrated_timestamps") == 0 && !cal_ext) {
                                    cal_ext = "VK_EXT_calibrated_timestamps";
                                    chosen = pds[i];
                                }
                            }
                        }
                        free(ep);
                    }
                    if (cal_ext && chosen) {
                        int is_khr = (strcmp(cal_ext, "VK_KHR_calibrated_timestamps") == 0);
                        PFN_vkGetPhysicalDeviceCalibrateableTimeDomainsKHR pDom =
                            (PFN_vkGetPhysicalDeviceCalibrateableTimeDomainsKHR)g_api.vk_host_gipa(
                                inst, is_khr ? "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR"
                                             : "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT");
                        if (!pDom) {
                            if (pDestroyInst) pDestroyInst(inst, NULL);
                            return (int32_t)0x80000015u;
                        }
                        uint32_t dn = 0;
                        VkTimeDomainKHR doms[16];
                        if (pDom(chosen, &dn, NULL) != VK_SUCCESS || dn == 0 || dn > 16 ||
                            pDom(chosen, &dn, doms) != VK_SUCCESS) {
                            if (pDestroyInst) pDestroyInst(inst, NULL);
                            return (int32_t)0x80000016u;
                        }
                        int has_qpc = 0, has_linux = 0;
                        for (uint32_t i = 0; i < dn; i++) {
                            if (doms[i] == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR) has_qpc = 1;
                            if (doms[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR ||
                                doms[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) has_linux = 1;
                        }
                        if (!has_qpc || has_linux) {
                            if (pDestroyInst) pDestroyInst(inst, NULL);
                            return (int32_t)0x80000017u;
                        }
                        float prio = 1.0f;
                        VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
                        VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, &cal_ext, NULL };
                        VkDevice vkdev = VK_NULL_HANDLE;
                        if (pCreateDev(chosen, &dci, NULL, &vkdev) == VK_SUCCESS && vkdev) {
                            PFN_vkGetCalibratedTimestampsKHR pCal =
                                (PFN_vkGetCalibratedTimestampsKHR)g_api.vk_host_gdpa(
                                    vkdev, is_khr ? "vkGetCalibratedTimestampsKHR"
                                                  : "vkGetCalibratedTimestampsEXT");
                            if (!pCal) {
                                pDestroyDev(vkdev, NULL);
                                if (pDestroyInst) pDestroyInst(inst, NULL);
                                return (int32_t)0x80000018u;
                            }
                            VkCalibratedTimestampInfoKHR ti = {
                                VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_KHR, NULL,
                                VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR
                            };
                            uint64_t ts = 0, max_dev = 0;
                            struct timespec bt_before = { 0, 0 }, bt_after = { 0, 0 };
                            clock_gettime(CLOCK_BOOTTIME, &bt_before);
                            VkResult cr = pCal(vkdev, 1, &ti, &ts, &max_dev);
                            clock_gettime(CLOCK_BOOTTIME, &bt_after);
                            pDestroyDev(vkdev, NULL);
                            if (cr != VK_SUCCESS) {
                                if (pDestroyInst) pDestroyInst(inst, NULL);
                                return (int32_t)0x80000019u;
                            }
                            uint64_t qpc_lo = ((uint64_t)bt_before.tv_sec * 1000000000ull + (uint64_t)bt_before.tv_nsec) / 100ull;
                            uint64_t qpc_hi = ((uint64_t)bt_after.tv_sec * 1000000000ull + (uint64_t)bt_after.tv_nsec) / 100ull;
                            /* Allow +/- 1 second slack for driver/clock_gettime jitter while proving 10 MHz QPC scale. */
                            if (ts + 10000000ull < qpc_lo || ts > qpc_hi + 10000000ull) {
                                if (pDestroyInst) pDestroyInst(inst, NULL);
                                return (int32_t)0x8000001Au;
                            }
                        }
                    }
                }
            }
            if (pDestroyInst) pDestroyInst(inst, NULL);
        }
    }

    if (ppDevice) *ppDevice = &g_mock_obj;
    return 0x00D31242;
}

__attribute__((visibility("default")))
MOCK_WINAPI int32_t D3D12GetDebugInterface(const void *riid, void **ppvDebug)
{
    (void)riid;
    if (ppvDebug) *ppvDebug = &g_mock_obj;
    return 0x00D31201;
}

static MOCK_WINAPI int32_t mock_resolve_only_fn(void)
{
    return 0x00D31299;
}

__attribute__((visibility("default")))
void *tt_d3d_resolve(const char *dll_name, const char *sym_name)
{
    if (!dll_name || !sym_name) return NULL;
    if (strcmp(dll_name, "d3d12") == 0) {
        if (strcmp(sym_name, "D3D12CreateDevice") == 0) return (void *)D3D12CreateDevice;
        if (strcmp(sym_name, "D3D12GetDebugInterface") == 0) return (void *)D3D12GetDebugInterface;
        if (strcmp(sym_name, "D3D12MockResolveOnly1440") == 0) return (void *)mock_resolve_only_fn;
    }
    if (strcmp(dll_name, "dxgi") == 0) {
        if (strcmp(sym_name, "CreateDXGIFactory1") == 0) return (void *)CreateDXGIFactory1;
    }
    return NULL;
}
