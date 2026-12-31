/*
 * Titania Native-Host D3D Bridge C ABI Contract (pure C99, zero C++ dependencies).
 *
 * Shared by Titania (src/d3d_native.cpp, src/vulkan.cpp, src/d3dkmt.cpp) and
 * native-host ELF builds of DXVK (libtitania_dxvk.so) and vkd3d-proton
 * (libtitania_vkd3d_proton.so).
 *
 * Calling convention:
 *   - All callbacks in struct tt_d3d_host_api and the native .so init/resolve
 *     entrypoints use the host C ABI (System V AMD64 / i386 cdecl).
 *   - Only vk_guest_gipa_winapi and the exported Windows D3D/DXGI DLL functions
 *     and COM vtable methods use Windows ABI (ms_abi on x86_64, stdcall on i386).
 */
#ifndef TITANIA_D3D_HOST_H
#define TITANIA_D3D_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef VK_VERSION_1_0
#ifndef VK_NO_PROTOTYPES
#define VK_NO_PROTOTYPES
#endif
#include <vulkan/vulkan_core.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define TT_D3D_HOST_ABI_VERSION 1u

/* Stack tag passed to create_hwnd_surface (matches src/vulkan.cpp live_inst_entry::d3d). */
enum tt_d3d_stack_kind {
    TT_D3D_KIND_UNKNOWN = 0,
    TT_D3D_KIND_DXVK    = 1,
    TT_D3D_KIND_VKD3D   = 2,
};

/* Handle/object kinds for d3dkmt_share_fd. */
enum tt_d3d_share_kind {
    TT_D3D_SHARE_MEM_NT    = 1,
    TT_D3D_SHARE_MEM_KMT   = 2,
    TT_D3D_SHARE_SEM_NT    = 3,
    TT_D3D_SHARE_SEM_KMT   = 4,
    TT_D3D_SHARE_FENCE_NT  = 5,
    TT_D3D_SHARE_FENCE_KMT = 6,
};

/* Versioned pure-SysV host callback table passed to tt_dxvk_init / tt_vkd3d_init. */
struct tt_d3d_host_api {
    uint32_t abi_version;   /* must equal TT_D3D_HOST_ABI_VERSION */
    uint32_t struct_size;   /* sizeof(struct tt_d3d_host_api) */

    /* 1. Pure-SysV Vulkan dispatch: ~99% returns direct host libvulkan/ICD pointers;
     *    only ~12 lifecycle/WSI commands route through thin SysV wrappers in Titania. */
    PFN_vkGetInstanceProcAddr vk_host_gipa;
    PFN_vkGetDeviceProcAddr   vk_host_gdpa;

    /* 2. Guest Windows-ABI (ms_abi / stdcall) vkGetInstanceProcAddr for PE interop
     *    (dxvk-nvapi, nvngx/DLSS, Streamline). */
    void *vk_guest_gipa_winapi;

    /* 3. WSI / HWND / Monitor callbacks (real Win32 HWND / HMONITOR handles). */
    VkResult (*create_hwnd_surface)(VkInstance inst, void *hwnd, uint8_t d3d_kind, VkSurfaceKHR *out);
    void     (*get_window_size)(void *hwnd, uint32_t *w, uint32_t *h);
    bool     (*is_window)(void *hwnd);
    bool     (*is_minimized)(void *hwnd);
    bool     (*is_occluded)(void *hwnd);
    void    *(*get_window_monitor)(void *hwnd);
    void    *(*enum_monitors)(uint32_t index);
    bool     (*get_monitor_info)(void *hmon, uint16_t name32[32], int32_t rect[4],
                                 uint32_t *w, uint32_t *h, uint32_t *hz_num, uint32_t *hz_den,
                                 const uint8_t **edid, size_t *edid_len);
    bool     (*set_fullscreen)(void *hwnd, void *hmon, bool enter,
                               uint32_t w, uint32_t h, uint32_t hz_num, uint32_t hz_den);
    void     (*resize_window)(void *hwnd, uint32_t w, uint32_t h);

    /* 4. Win32 sync handles, D3DKMT FD sharing, DXGI factory & process metadata. */
    void     (*set_event)(void *hEvent);
    void    *(*create_semaphore)(int32_t init, int32_t max);
    void     (*release_semaphore)(void *hSem, int32_t count);
    void     (*close_handle)(void *h);
    void    *(*duplicate_handle)(void *h, uint32_t access); /* access == 0 -> DUPLICATE_SAME_ACCESS; bInheritHandle = FALSE */
    int32_t  (*d3dkmt_share_fd)(int fd, uint32_t kind, const void *meta, size_t meta_sz, void **out_nt_or_kmt); /* duplicates fd */
    int      (*d3dkmt_open_fd)(void *nt_or_kmt, void *meta_out, size_t *meta_sz); /* returns new FD_CLOEXEC fd or -1 */
    void     (*d3dkmt_release_kmt)(void *kmt); /* releases global KMT handle created by TT_D3D_SHARE_*_KMT */
    int32_t  (*create_dxgi_factory1)(const void *iid, void **out);
    bool     (*get_env)(const char *name, char *buf, size_t cap);
    bool     (*get_exe_name)(char *buf, size_t cap);

    /* 5. Anchored vertical-blank sync & fullscreen window state helpers (appended; ABI v1 compatible). */
    void     (*wait_vblank)(void *hmon);
    bool     (*get_window_style)(void *hwnd, int32_t *style, int32_t *exstyle);
    void     (*set_window_style)(void *hwnd, int32_t style, int32_t exstyle);
    bool     (*get_window_rect)(void *hwnd, int32_t rect[4]);
    void     (*set_window_rect)(void *hwnd, int32_t x, int32_t y, int32_t w, int32_t h, bool topmost, bool restore_coords);

    /* 6. Win32 sync wait & named/secured D3DKMT shared-handle bridge (appended; ABI v1 compatible). */
    bool     (*wait_handle)(void *h, uint32_t timeout_ms);
    int32_t  (*d3dkmt_share_fd_ex)(int fd, uint32_t kind, const void *meta, size_t meta_sz,
                                   const void *sec_attr, uint32_t access, const uint16_t *name,
                                   void **out_nt_or_kmt);
    int32_t  (*d3dkmt_open_nt_handle_from_name)(const uint16_t *name, uint32_t access, void **out_handle);
};

/* Minimum struct_size of original ABI v1 hosts (before optional trailing callbacks in section 5). */
#define TT_D3D_HOST_API_V1_BASE_SIZE \
    (offsetof(struct tt_d3d_host_api, get_exe_name) + sizeof(((struct tt_d3d_host_api *)0)->get_exe_name))

/*
 * Native .so entrypoints (loaded via dlopen(..., RTLD_LOCAL | RTLD_NOW)):
 *   - libtitania_dxvk.so:         int tt_dxvk_init(const struct tt_d3d_host_api *api);
 *   - libtitania_vkd3d_proton.so: int tt_vkd3d_init(const struct tt_d3d_host_api *api);
 *   Return 0 on success; non-zero triggers clean fallback to PE DLLs.
 *   Re-entrancy invariant: tt_dxvk_init / tt_vkd3d_init run under Titania's loader
 *   and native-stack init locks and MUST NOT call create_dxgi_factory1() or LoadLibrary().
 *
 * Optional per-DLL export hooks (if absent, Titania resolves known Windows exports via dlsym):
 *   - void *tt_d3d_resolve(const char *dll_name, const char *sym_name);
 *   - const char *const *tt_d3d_exports(const char *dll_name);  (NULL-terminated array)
 */
typedef int (*tt_d3d_native_init_fn)(const struct tt_d3d_host_api *api);
typedef void *(*tt_d3d_native_resolve_fn)(const char *dll_name, const char *sym_name);
typedef const char *const *(*tt_d3d_native_exports_fn)(const char *dll_name);

#ifdef __cplusplus
}
#endif

#endif /* TITANIA_D3D_HOST_H */
