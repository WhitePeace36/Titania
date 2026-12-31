/* Mock native-host vkd3d-proton .so for tests/test_d3d_native_bridge_1440.c (pure C99). */
#define _GNU_SOURCE
#include "titania_d3d_host.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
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
        !g_api.close_handle || !g_api.d3dkmt_share_fd || !g_api.d3dkmt_open_fd ||
        !g_api.d3dkmt_release_kmt)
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

    /* 3. Verify Win32 handle callbacks: signal caller's Event + create/release/close Semaphore. */
    if (pAdapter) g_api.set_event(pAdapter);
    void *hSem = g_api.create_semaphore(0, 4);
    if (!hSem) return (int32_t)0x80000006u;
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
    return NULL;
}
