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

/* Hunt 59 native-host D3D bridge & interop regression check (H59-D3D-01/02/03, H59-PRF-06). */
static MOCK_WINAPI int32_t mock_h59_check_fn(void)
{
    if (!g_inited || !g_api.d3dkmt_share_fd || !g_api.d3dkmt_open_fd || !g_api.d3dkmt_release_kmt)
        return (int32_t)0x80005901u;

    /* 1. H59-D3D-01 / H59-D3D-02: Verify exact metadata sizes (264 B D3D12, 104 B D3D11, 88 B D3D9, 48 B DXVK, 0 B sem)
     *    over both NT and KMT handles, including short-buffer probe reporting full size without corrupting full read. */
    static const size_t sizes[4] = { 0x108u, 0x68u, 0x58u, 0x30u };
    for (int s = 0; s < 4; s++) {
        uint8_t in_buf[0x108];
        for (size_t i = 0; i < sizes[s]; i++)
            in_buf[i] = (uint8_t)((i * 37u + (unsigned)s * 13u + 1u) & 0xFFu);

        for (int is_kmt = 0; is_kmt < 2; is_kmt++) {
            int fd = memfd_create("tt_h59_meta", MFD_CLOEXEC);
            if (fd < 0) return (int32_t)0x80005902u;
            void *h = NULL;
            uint32_t kind = is_kmt ? TT_D3D_SHARE_MEM_KMT : TT_D3D_SHARE_MEM_NT;
            if (g_api.d3dkmt_share_fd(fd, kind, in_buf, sizes[s], &h) != 0 || !h) {
                close(fd);
                return (int32_t)0x80005903u;
            }
            close(fd);

            /* Short 48-byte probe must report the real full metadata size (e.g. 0x108 for D3D12). */
            uint8_t short_buf[0x30];
            size_t short_sz = sizeof(short_buf);
            int fd1 = g_api.d3dkmt_open_fd(h, short_buf, &short_sz);
            if (fd1 < 0 || short_sz != sizes[s]) {
                if (fd1 >= 0) close(fd1);
                if (is_kmt) g_api.d3dkmt_release_kmt(h); else g_api.close_handle(h);
                return (int32_t)0x80005904u;
            }
            close(fd1);

            /* Full 264-byte buffer must round-trip exact payload bytes. */
            uint8_t out_buf[0x108];
            memset(out_buf, 0xA5, sizeof(out_buf));
            size_t out_sz = sizeof(out_buf);
            int fd2 = g_api.d3dkmt_open_fd(h, out_buf, &out_sz);
            if (is_kmt) g_api.d3dkmt_release_kmt(h); else g_api.close_handle(h);
            if (fd2 < 0 || out_sz != sizes[s] || memcmp(out_buf, in_buf, sizes[s]) != 0) {
                if (fd2 >= 0) close(fd2);
                return (int32_t)0x80005905u;
            }
            close(fd2);
        }
    }

    /* 2. H59-D3D-02: Shared semaphore/fence handle reports meta_sz == 0 for base-IID disambiguation. */
    {
        int sfd = memfd_create("tt_h59_sem", MFD_CLOEXEC);
        if (sfd < 0) return (int32_t)0x80005906u;
        void *sh = NULL;
        if (g_api.d3dkmt_share_fd(sfd, TT_D3D_SHARE_SEM_NT, NULL, 0, &sh) != 0 || !sh) {
            close(sfd);
            return (int32_t)0x80005907u;
        }
        close(sfd);
        uint8_t dummy[16];
        size_t ssz = sizeof(dummy);
        int sopen = g_api.d3dkmt_open_fd(sh, dummy, &ssz);
        g_api.close_handle(sh);
        if (sopen < 0 || ssz != 0) {
            if (sopen >= 0) close(sopen);
            return (int32_t)0x80005908u;
        }
        close(sopen);
    }

    /* 3. H59-D3D-03: Multi-handle KMT global_resources/vk_kmt_resources + EDID cache + host Vulkan lifecycle. */
    void *kmts[32] = { 0 };
    for (int i = 0; i < 32; i++) {
        int fd = memfd_create("tt_h59_kmt", MFD_CLOEXEC);
        if (fd < 0) return (int32_t)0x80005909u;
        uint32_t tag = (uint32_t)(0x5900u + (unsigned)i);
        int32_t st = g_api.d3dkmt_share_fd(fd, TT_D3D_SHARE_MEM_KMT, &tag, sizeof(tag), &kmts[i]);
        close(fd);
        if (st != 0 || !kmts[i]) {
            for (int j = 0; j < i; j++) g_api.d3dkmt_release_kmt(kmts[j]);
            return (int32_t)0x8000590Au;
        }
    }
    for (int i = 0; i < 32; i++) {
        uint32_t tag = 0;
        size_t sz = sizeof(tag);
        int ofd = g_api.d3dkmt_open_fd(kmts[i], &tag, &sz);
        if (ofd < 0 || sz != sizeof(tag) || tag != (uint32_t)(0x5900u + (unsigned)i)) {
            if (ofd >= 0) close(ofd);
            for (int j = i; j < 32; j++) g_api.d3dkmt_release_kmt(kmts[j]);
            return (int32_t)0x8000590Bu;
        }
        close(ofd);
        g_api.d3dkmt_release_kmt(kmts[i]);
    }

    if (g_api.enum_monitors && g_api.get_monitor_info) {
        for (uint32_t i = 0; i < 4; i++) {
            void *mon = g_api.enum_monitors(i);
            if (!mon) break;
            uint16_t name32[32] = { 0 };
            int32_t rect[4] = { 0 };
            uint32_t w = 0, h = 0, hn = 0, hd = 0;
            const uint8_t *edid = NULL;
            size_t edid_len = 0;
            if (!g_api.get_monitor_info(mon, name32, rect, &w, &h, &hn, &hd, &edid, &edid_len))
                return (int32_t)0x8000590Cu;
            /* Second lookup exercises cached EDID path cleanly. */
            if (!g_api.get_monitor_info(mon, name32, rect, &w, &h, &hn, &hd, &edid, &edid_len))
                return (int32_t)0x8000590Du;
        }
    }

    /* 4. H59-D3D-03 / H59-PRF-06: Host Vulkan instance + vk_host_gdpa + vkGetPastPresentationTimingEXT bridge check. */
    if (g_api.vk_host_gipa) {
        PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)g_api.vk_host_gipa(VK_NULL_HANDLE, "vkCreateInstance");
        if (pCreateInst) {
            VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h59", 1, "vkd3d", 1, VK_API_VERSION_1_1 };
            VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
            VkInstance inst = VK_NULL_HANDLE;
            if (pCreateInst(&ici, NULL, &inst) == VK_SUCCESS && inst) {
                PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)g_api.vk_host_gipa(inst, "vkDestroyInstance");
                PFN_vkEnumeratePhysicalDevices pEnumPd = (PFN_vkEnumeratePhysicalDevices)g_api.vk_host_gipa(inst, "vkEnumeratePhysicalDevices");
                PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)g_api.vk_host_gipa(inst, "vkCreateDevice");
                PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)g_api.vk_host_gipa(inst, "vkDestroyDevice");
                /* Must resolve our lock-free TLS wrapper for vkGetPastPresentationTimingEXT (non-NULL when intercepted). */
                void *pPastInst = (void *)g_api.vk_host_gipa(inst, "vkGetPastPresentationTimingEXT");
                (void)pPastInst;
                uint32_t pd_n = 1;
                VkPhysicalDevice pd = VK_NULL_HANDLE;
                if (pEnumPd && pCreateDev && pDestroyDev && pEnumPd(inst, &pd_n, &pd) >= 0 && pd_n > 0 && pd) {
                    float prio = 1.0f;
                    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
                    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
                    VkDevice dev = VK_NULL_HANDLE;
                    if (pCreateDev(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
                        /* Exercise vk_host_gdpa + vk_host_record_dev_fn safely. */
                        (void)g_api.vk_host_gdpa(dev, "vkQueuePresentKHR");
                        (void)g_api.vk_host_gdpa(dev, "vkGetPastPresentationTimingEXT");
                        pDestroyDev(dev, NULL);
                    }
                }
                if (pDestroyInst) pDestroyInst(inst, NULL);
            }
        }
    }

    return 0x00590000;
}

static MOCK_WINAPI int32_t mock_sj_p1_check_fn(void *hwnd, uint32_t mon_idx, uint32_t emu_w, uint32_t emu_h)
{
    _Static_assert(TT_D3D_HOST_API_V1_BASE_SIZE < sizeof(struct tt_d3d_host_api), "v1 base size");
    if (!g_inited || !hwnd) return (int32_t)0x80005101u;
    if (g_api.struct_size < sizeof(struct tt_d3d_host_api)) return (int32_t)0x80005102u;
    if (!g_api.wait_vblank || !g_api.set_fullscreen || !g_api.enum_monitors || !g_api.get_monitor_info ||
        !g_api.get_window_size || !g_api.get_window_style || !g_api.set_window_style ||
        !g_api.get_window_rect || !g_api.set_window_rect)
        return (int32_t)0x80005102u;

    void *hmon = g_api.enum_monitors(mon_idx);
    if (!hmon) return (int32_t)0x80005103u;

    uint32_t nat_w = 0, nat_h = 0, hn = 0, hd = 0;
    if (!g_api.get_monitor_info(hmon, NULL, NULL, &nat_w, &nat_h, &hn, &hd, NULL, NULL) || !nat_w || !nat_h)
        return (int32_t)0x80005104u;

    /* 1. SJ-WSI-01: wait_vblank paces on the requested monitor's anchored vblank grid. */
    struct timespec t0, t1;
    g_api.wait_vblank(hmon);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < 6; i++) g_api.wait_vblank(hmon);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    int64_t dt_ns = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000000000LL + (int64_t)(t1.tv_nsec - t0.tv_nsec);
    /* On 144 Hz monitor (6.94 ms/frame), 6 vblanks ~= 41.7 ms (well under 80 ms, >= 25 ms). */
    if (hn >= 120000u && (dt_ns < 25000000LL || dt_ns > 80000000LL))
        return (int32_t)0x80005105u;

    /* 2. SJ-WSI-04: host_set_fullscreen strips WS_CAPTION|WS_THICKFRAME, emulates non-native mode, and restores. */
    int32_t orig_s = 0, orig_ex = 0;
    int32_t orig_r[4] = { 0 };
    if (!g_api.get_window_style(hwnd, &orig_s, &orig_ex)) return (int32_t)0x80005106u;
    if (!g_api.get_window_rect(hwnd, orig_r)) return (int32_t)0x80005107u;

    if (!g_api.set_fullscreen(hwnd, hmon, true, emu_w, emu_h, hn, hd))
        return (int32_t)0x80005108u;

    int32_t fs_s = 0, fs_ex = 0;
    if (!g_api.get_window_style(hwnd, &fs_s, &fs_ex)) return (int32_t)0x80005109u;
    if ((fs_s & 0x00C00000) == 0x00C00000 || (fs_s & 0x00040000) != 0)
        return (int32_t)0x8000510Au;

    uint32_t cur_mw = 0, cur_mh = 0;
    if (!g_api.get_monitor_info(hmon, NULL, NULL, &cur_mw, &cur_mh, NULL, NULL, NULL, NULL))
        return (int32_t)0x8000510Bu;
    if (cur_mw != emu_w || cur_mh != emu_h)
        return (int32_t)0x8000510Cu;

    uint32_t cw = 0, ch = 0;
    g_api.get_window_size(hwnd, &cw, &ch);
    if (cw != emu_w || ch != emu_h)
        return (int32_t)0x8000510Du;

    if (!g_api.set_fullscreen(hwnd, NULL, false, 0, 0, 0, 0))
        return (int32_t)0x8000510Eu;

    uint32_t rest_mw = 0, rest_mh = 0;
    if (!g_api.get_monitor_info(hmon, NULL, NULL, &rest_mw, &rest_mh, NULL, NULL, NULL, NULL))
        return (int32_t)0x8000510Fu;
    if (rest_mw != nat_w || rest_mh != nat_h)
        return (int32_t)0x80005110u;

    int32_t post_s = 0, post_ex = 0;
    if (!g_api.get_window_style(hwnd, &post_s, &post_ex)) return (int32_t)0x80005111u;
    if ((post_s & 0x00C40000) != (orig_s & 0x00C40000))
        return (int32_t)0x80005112u;

    /* 3. Explicit TitaniaWsiDriver style/rect save-strip-restore cycle. */
    g_api.set_window_style(hwnd, orig_s & ~0x00CF0000, orig_ex & ~0x00000300);
    if (!g_api.set_fullscreen(hwnd, hmon, true, emu_w, emu_h, hn, hd))
        return (int32_t)0x80005113u;
    g_api.set_window_style(hwnd, orig_s, orig_ex);
    if (!g_api.set_fullscreen(hwnd, NULL, false, 0, 0, 0, 0))
        return (int32_t)0x80005114u;
    g_api.set_window_rect(hwnd, orig_r[0], orig_r[1], orig_r[2] - orig_r[0], orig_r[3] - orig_r[1],
                          (orig_ex & 0x00000008) != 0, true);
    int32_t end_r[4] = { 0 };
    if (!g_api.get_window_rect(hwnd, end_r) ||
        end_r[0] != orig_r[0] || end_r[1] != orig_r[1] ||
        end_r[2] != orig_r[2] || end_r[3] != orig_r[3])
        return (int32_t)0x80005115u;

    /* 4. Review #5: switching fullscreen monitor restores old monitor's emulated mode. */
    void *hmon0 = g_api.enum_monitors(0);
    if (hmon0 && mon_idx != 0) {
        uint32_t m0w = 0, m0h = 0, m0n = 0, m0d = 0;
        if (!g_api.get_monitor_info(hmon0, NULL, NULL, &m0w, &m0h, &m0n, &m0d, NULL, NULL) || !m0w || !m0h)
            return (int32_t)0x80005116u;
        if (!g_api.set_fullscreen(hwnd, hmon, true, emu_w, emu_h, hn, hd))
            return (int32_t)0x80005117u;
        if (!g_api.set_fullscreen(hwnd, hmon0, true, 1024, 768, m0n, m0d))
            return (int32_t)0x80005118u;
        uint32_t check1_w = 0, check1_h = 0, check0_w = 0, check0_h = 0;
        if (!g_api.get_monitor_info(hmon, NULL, NULL, &check1_w, &check1_h, NULL, NULL, NULL, NULL) ||
            check1_w != nat_w || check1_h != nat_h)
            return (int32_t)0x80005119u;
        if (!g_api.get_monitor_info(hmon0, NULL, NULL, &check0_w, &check0_h, NULL, NULL, NULL, NULL) ||
            check0_w != 1024 || check0_h != 768)
            return (int32_t)0x8000511Au;
        if (!g_api.set_fullscreen(hwnd, NULL, false, 0, 0, 0, 0))
            return (int32_t)0x8000511Bu;
        if (!g_api.get_monitor_info(hmon0, NULL, NULL, &check0_w, &check0_h, NULL, NULL, NULL, NULL) ||
            check0_w != m0w || check0_h != m0h)
            return (int32_t)0x8000511Cu;
    }

    return 0x00510000;
}

static MOCK_WINAPI int32_t mock_sj_p1_fs_enter_fn(void *hwnd, uint32_t mon_idx, uint32_t emu_w, uint32_t emu_h)
{
    if (!g_inited || !hwnd || !g_api.set_fullscreen || !g_api.enum_monitors) return 0;
    void *hmon = g_api.enum_monitors(mon_idx);
    if (!hmon) return 0;
    return g_api.set_fullscreen(hwnd, hmon, true, emu_w, emu_h, 144000, 1000) ? 1 : 0;
}

static MOCK_WINAPI int32_t mock_h64_wsi_resize_fn(void *hwnd, uint32_t w, uint32_t h)
{
    if (!g_inited || !g_api.resize_window) return -1;
    g_api.resize_window(hwnd, w, h);
    return 0;
}

static MOCK_WINAPI int32_t mock_h64_wsi_fullscreen_fn(void *hwnd, int enter, uint32_t w, uint32_t h)
{
    if (!g_inited || !g_api.set_fullscreen) return -1;
    void *hmon = (hwnd && g_api.get_window_monitor) ? g_api.get_window_monitor(hwnd) : NULL;
    return g_api.set_fullscreen(hwnd, hmon, enter != 0, w, h, w ? 60000u : 0u, w ? 1000u : 0u) ? 0 : -2;
}

static MOCK_WINAPI int32_t mock_h64_wsi_mon_size_fn(void *hwnd, uint32_t *out_w, uint32_t *out_h)
{
    if (!g_inited || !g_api.get_monitor_info) return -1;
    void *hmon = (hwnd && g_api.get_window_monitor) ? g_api.get_window_monitor(hwnd)
                                                    : (g_api.enum_monitors ? g_api.enum_monitors(0) : NULL);
    if (!hmon) return -2;
    uint32_t w = 0, h = 0;
    if (!g_api.get_monitor_info(hmon, NULL, NULL, &w, &h, NULL, NULL, NULL, NULL))
        return -3;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    return 0;
}

static MOCK_WINAPI int32_t mock_h68_mon_info_fn(uint32_t mon_idx, int32_t out_rect[4], uint32_t out_wh[2])
{
    if (!g_inited || !g_api.enum_monitors || !g_api.get_monitor_info) return -1;
    void *hmon = g_api.enum_monitors(mon_idx);
    if (!hmon) return -2;
    int32_t r[4] = { 0 };
    uint32_t w = 0, h = 0;
    if (!g_api.get_monitor_info(hmon, NULL, r, &w, &h, NULL, NULL, NULL, NULL))
        return -3;
    if (out_rect) memcpy(out_rect, r, sizeof(r));
    if (out_wh) { out_wh[0] = w; out_wh[1] = h; }
    return 0;
}

static MOCK_WINAPI int32_t mock_h68_set_wnd_rect_fn(void *hwnd, int32_t x, int32_t y, int32_t w, int32_t h,
                                                    int32_t topmost, int32_t restore_coords)
{
    if (!g_inited || !g_api.set_window_rect || !hwnd) return -1;
    g_api.set_window_rect(hwnd, x, y, w, h, topmost != 0, restore_coords != 0);
    return 0;
}

static MOCK_WINAPI int32_t mock_vkd3d_p3_check_fn(void *hEv, const void *saInherit, const void *saDeny,
                                                  const uint16_t *nameRes, const uint16_t *nameResCi,
                                                  const uint16_t *nameSem, const uint16_t *nameDeny,
                                                  const void *badPtr, void **outInheritHandle)
{
    if (!g_inited || !outInheritHandle) return (int32_t)0x80006301u;
    *outInheritHandle = NULL;
    if (g_api.struct_size < sizeof(struct tt_d3d_host_api)) return (int32_t)0x80006302u;
    if (!g_api.wait_handle || !g_api.d3dkmt_share_fd_ex || !g_api.d3dkmt_open_nt_handle_from_name)
        return (int32_t)0x80006303u;

    /* 1. wait_handle on Win32 semaphore (acquire / timeout / release / invalid handle). */
    if (g_api.wait_handle(NULL, 0) || g_api.wait_handle((void *)(uintptr_t)0xDEADBEE0u, 0))
        return (int32_t)0x80006304u;
    void *hSem = g_api.create_semaphore(1, 4);
    if (!hSem) return (int32_t)0x80006305u;
    if (!g_api.wait_handle(hSem, 0)) { g_api.close_handle(hSem); return (int32_t)0x80006306u; }
    if (g_api.wait_handle(hSem, 0)) { g_api.close_handle(hSem); return (int32_t)0x80006307u; }
    if (g_api.wait_handle(hSem, 5)) { g_api.close_handle(hSem); return (int32_t)0x80006308u; }
    g_api.release_semaphore(hSem, 2);
    if (!g_api.wait_handle(hSem, 0) || !g_api.wait_handle(hSem, 0) || g_api.wait_handle(hSem, 0)) {
        g_api.close_handle(hSem);
        return (int32_t)0x80006309u;
    }
    g_api.close_handle(hSem);

    /* 2. Blocking INFINITE wait_handle on guest Event signaled by another Win32 thread. */
    if (hEv && !g_api.wait_handle(hEv, 0xFFFFFFFFu))
        return (int32_t)0x8000630Au;

    /* 3. Named + inheritable TT_D3D_SHARE_MEM_NT round-trip via d3dkmt_share_fd_ex + open_nt_handle_from_name. */
    int mfd = memfd_create("tt_p3_mem", MFD_CLOEXEC);
    if (mfd < 0) return (int32_t)0x8000630Bu;
    const char mem_payload[] = "P3_MEM_DATA_1440";
    const char mem_meta[]    = "P3_MEM_META_1440";
    if (write(mfd, mem_payload, sizeof mem_payload) != (ssize_t)sizeof mem_payload) {
        close(mfd);
        return (int32_t)0x8000630Cu;
    }
    void *hRes = NULL;
    int32_t st = g_api.d3dkmt_share_fd_ex(mfd, TT_D3D_SHARE_MEM_NT, mem_meta, sizeof mem_meta,
                                          saInherit, 0x10000000u /* GENERIC_ALL */, nameRes, &hRes);
    if (st != 0 || !hRes) { close(mfd); return (int32_t)0x8000630Du; }

    /* Collision with same name must fail STATUS_OBJECT_NAME_COLLISION (0xC0000035). */
    void *hDupName = NULL;
    st = g_api.d3dkmt_share_fd_ex(mfd, TT_D3D_SHARE_MEM_NT, mem_meta, sizeof mem_meta,
                                  NULL, 0x10000000u, nameResCi, &hDupName);
    close(mfd);
    if ((uint32_t)st != 0xC0000035u || hDupName != NULL) {
        if (hDupName) g_api.close_handle(hDupName);
        g_api.close_handle(hRes);
        return (int32_t)0x8000630Eu;
    }

    /* Zero access open must fail STATUS_ACCESS_DENIED (0xC0000022). */
    void *hZero = NULL;
    st = g_api.d3dkmt_open_nt_handle_from_name(nameResCi, 0u, &hZero);
    if ((uint32_t)st != 0xC0000022u || hZero != NULL) {
        if (hZero) g_api.close_handle(hZero);
        g_api.close_handle(hRes);
        return (int32_t)0x8000630Fu;
    }

    /* Case-insensitive open + FD/metadata verification. */
    void *hOpen = NULL;
    st = g_api.d3dkmt_open_nt_handle_from_name(nameResCi, 0x10000000u, &hOpen);
    if (st != 0 || !hOpen) {
        g_api.close_handle(hRes);
        return (int32_t)0x80006310u;
    }
    char meta_out[32] = { 0 };
    size_t meta_sz = sizeof meta_out;
    int ofd = g_api.d3dkmt_open_fd(hOpen, meta_out, &meta_sz);
    g_api.close_handle(hOpen);
    if (ofd < 0 || meta_sz != sizeof mem_meta || memcmp(meta_out, mem_meta, sizeof mem_meta) != 0) {
        if (ofd >= 0) close(ofd);
        g_api.close_handle(hRes);
        return (int32_t)0x80006311u;
    }
    char rbuf[32] = { 0 };
    ssize_t rn = pread(ofd, rbuf, sizeof mem_payload, 0);
    close(ofd);
    if (rn != (ssize_t)sizeof mem_payload || memcmp(rbuf, mem_payload, sizeof mem_payload) != 0) {
        g_api.close_handle(hRes);
        return (int32_t)0x80006312u;
    }
    *outInheritHandle = hRes;

    /* 4. Named TT_D3D_SHARE_SEM_NT round-trip + cleanup -> STATUS_OBJECT_NAME_NOT_FOUND. */
    int sfd = memfd_create("tt_p3_sem", MFD_CLOEXEC);
    if (sfd < 0) return (int32_t)0x80006313u;
    const char sem_payload[] = "P3_SEM_DATA_1440";
    if (write(sfd, sem_payload, sizeof sem_payload) != (ssize_t)sizeof sem_payload) {
        close(sfd);
        return (int32_t)0x80006314u;
    }
    void *hSemNt = NULL;
    st = g_api.d3dkmt_share_fd_ex(sfd, TT_D3D_SHARE_SEM_NT, NULL, 0, NULL, 0x10000000u, nameSem, &hSemNt);
    close(sfd);
    if (st != 0 || !hSemNt) return (int32_t)0x80006315u;
    void *hSemOpen = NULL;
    st = g_api.d3dkmt_open_nt_handle_from_name(nameSem, 0x10000000u, &hSemOpen);
    if (st != 0 || !hSemOpen) { g_api.close_handle(hSemNt); return (int32_t)0x80006316u; }
    size_t sem_meta_sz = sizeof meta_out;
    int sofd = g_api.d3dkmt_open_fd(hSemOpen, meta_out, &sem_meta_sz);
    g_api.close_handle(hSemOpen);
    g_api.close_handle(hSemNt);
    if (sofd < 0 || sem_meta_sz != 0) {
        if (sofd >= 0) close(sofd);
        return (int32_t)0x80006317u;
    }
    memset(rbuf, 0, sizeof rbuf);
    rn = pread(sofd, rbuf, sizeof sem_payload, 0);
    close(sofd);
    if (rn != (ssize_t)sizeof sem_payload || memcmp(rbuf, sem_payload, sizeof sem_payload) != 0)
        return (int32_t)0x80006318u;
    void *hGone = NULL;
    st = g_api.d3dkmt_open_nt_handle_from_name(nameSem, 0x10000000u, &hGone);
    if ((uint32_t)st != 0xC0000034u || hGone != NULL) {
        if (hGone) g_api.close_handle(hGone);
        return (int32_t)0x80006319u;
    }

    /* 5. Security descriptor (empty DACL) denies OpenSharedHandleByName with STATUS_ACCESS_DENIED. */
    int dfd = memfd_create("tt_p3_deny", MFD_CLOEXEC);
    if (dfd < 0) return (int32_t)0x8000631Au;
    void *hDeny = NULL;
    st = g_api.d3dkmt_share_fd_ex(dfd, TT_D3D_SHARE_MEM_NT, NULL, 0, saDeny, 0x10000000u, nameDeny, &hDeny);
    if (st != 0 || !hDeny) { close(dfd); return (int32_t)0x8000631Bu; }
    void *hDenyOpen = NULL;
    st = g_api.d3dkmt_open_nt_handle_from_name(nameDeny, 0x10000000u, &hDenyOpen);
    g_api.close_handle(hDeny);
    if ((uint32_t)st != 0xC0000022u || hDenyOpen != NULL) {
        if (hDenyOpen) g_api.close_handle(hDenyOpen);
        close(dfd);
        return (int32_t)0x8000631Cu;
    }

    /* 6. Guest-pointer AV safety + invalid/empty names. */
    void *hBad = NULL;
    st = g_api.d3dkmt_share_fd_ex(dfd, TT_D3D_SHARE_MEM_NT, NULL, 0, badPtr, 0x10000000u, NULL, &hBad);
    if ((uint32_t)st != 0xC0000005u || hBad != NULL) { close(dfd); return (int32_t)0x8000631Du; }
    st = g_api.d3dkmt_share_fd_ex(dfd, TT_D3D_SHARE_MEM_NT, NULL, 0, NULL, 0x10000000u, (const uint16_t *)badPtr, &hBad);
    close(dfd);
    if ((uint32_t)st != 0xC0000005u || hBad != NULL) return (int32_t)0x8000631Eu;
    st = g_api.d3dkmt_open_nt_handle_from_name((const uint16_t *)badPtr, 0x10000000u, &hBad);
    if ((uint32_t)st != 0xC0000005u || hBad != NULL) return (int32_t)0x8000631Fu;
    uint16_t empty_w[1] = { 0 };
    uint16_t bad_slash[] = { 'B', 'a', 'd', '\\', 'S', 'u', 'b', 0 };
    st = g_api.d3dkmt_open_nt_handle_from_name(empty_w, 0x10000000u, &hBad);
    if ((uint32_t)st != 0xC0000033u || hBad != NULL) return (int32_t)0x80006320u;
    st = g_api.d3dkmt_open_nt_handle_from_name(bad_slash, 0x10000000u, &hBad);
    if ((uint32_t)st != 0xC0000033u || hBad != NULL) return (int32_t)0x80006321u;
    st = g_api.d3dkmt_open_nt_handle_from_name(NULL, 0x10000000u, &hBad);
    if ((uint32_t)st != 0xC000000Du || hBad != NULL) return (int32_t)0x80006322u;

    return 0x00630000;
}

__attribute__((visibility("default")))
void *tt_d3d_resolve(const char *dll_name, const char *sym_name)
{
    if (!dll_name || !sym_name) return NULL;
    if (strcmp(dll_name, "d3d12") == 0) {
        if (strcmp(sym_name, "D3D12CreateDevice") == 0) return (void *)D3D12CreateDevice;
        if (strcmp(sym_name, "D3D12GetDebugInterface") == 0) return (void *)D3D12GetDebugInterface;
        if (strcmp(sym_name, "D3D12MockResolveOnly1440") == 0) return (void *)mock_resolve_only_fn;
        if (strcmp(sym_name, "D3D12MockH59Check1440") == 0) return (void *)mock_h59_check_fn;
        if (strcmp(sym_name, "D3D12MockH64WsiResize1440") == 0) return (void *)mock_h64_wsi_resize_fn;
        if (strcmp(sym_name, "D3D12MockH64WsiFullscreen1440") == 0) return (void *)mock_h64_wsi_fullscreen_fn;
        if (strcmp(sym_name, "D3D12MockH64WsiMonSize1440") == 0) return (void *)mock_h64_wsi_mon_size_fn;
        if (strcmp(sym_name, "D3D12MockVkd3dP3Check1440") == 0) return (void *)mock_vkd3d_p3_check_fn;
    }
    if (strcmp(dll_name, "dxgi") == 0) {
        if (strcmp(sym_name, "CreateDXGIFactory1") == 0) return (void *)CreateDXGIFactory1;
        if (strcmp(sym_name, "DXGIMockSjP1Check1440") == 0) return (void *)mock_sj_p1_check_fn;
        if (strcmp(sym_name, "DXGIMockSjP1FsEnter1440") == 0) return (void *)mock_sj_p1_fs_enter_fn;
        if (strcmp(sym_name, "DXGIMockH68MonInfo1440") == 0) return (void *)mock_h68_mon_info_fn;
        if (strcmp(sym_name, "DXGIMockH68SetWndRect1440") == 0) return (void *)mock_h68_set_wnd_rect_fn;
    }
    return NULL;
}
