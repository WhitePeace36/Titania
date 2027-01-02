/*
 * d3d_native.cpp: Host-side bridge for Native-Host ELF DXVK (libtitania_dxvk.so)
 * and Native-Host ELF vkd3d-proton (libtitania_vkd3d_proton.so).
 *
 * - Loads native .so stacks lazily via dlopen(..., RTLD_LOCAL | RTLD_NOW) so
 *   libstdc++ / internal symbols never enter global symbol scope.
 * - Passes a versioned pure-SysV struct tt_d3d_host_api callback table to
 *   tt_dxvk_init() / tt_vkd3d_init(); missing .so or ABI mismatch falls back
 *   cleanly to Titania's existing PE DXVK / vkd3d-proton path.
 * - Registers resolved ms_abi/stdcall exports as standard Titania export tables
 *   so loader.cpp automatically synthesizes PE images with 16-byte hookable x64
 *   thunk prologues, and records ELF PF_X / non-exec PT_LOAD ranges for loader
 *   is_code() and Trap 5 VirtualProtect() COM-vtable hookability.
 */
#include "titania.h"
#include "titania_d3d_host.h"
#include "display.h"
#include "user.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

extern std::string tt_bundled_path(const char *sub);   /* src/proton.cpp */

/* Pure-SysV Vulkan & D3DKMT bridge functions (src/vulkan.cpp, src/d3dkmt.cpp). */
extern "C" {
PFN_vkVoidFunction tt_vk_host_gipa(VkInstance inst, const char *name);
PFN_vkVoidFunction tt_vk_host_gdpa(VkDevice dev, const char *name);
void              *tt_vk_guest_gipa_ptr(void);
VkResult           tt_vk_host_create_hwnd_surface(VkInstance inst, void *hwnd, uint8_t d3d_kind, VkSurfaceKHR *out);
int32_t            tt_d3dkmt_host_share_fd(int fd, uint32_t kind, const void *meta, size_t meta_sz, void **out_nt_or_kmt);
int32_t            tt_d3dkmt_host_share_fd_ex(int fd, uint32_t kind, const void *meta, size_t meta_sz,
                                              const void *sec_attr, uint32_t access, const uint16_t *name,
                                              void **out_nt_or_kmt);
int                tt_d3dkmt_host_open_fd(void *nt_or_kmt, void *meta_out, size_t *meta_sz);
int32_t            tt_d3dkmt_host_open_nt_handle_from_name(const uint16_t *name, uint32_t access, void **out_handle);
void               tt_d3dkmt_host_release_kmt(void *kmt);
}

namespace {

enum NativeStackIdx {
    STACK_DXVK  = 0,
    STACK_VKD3D = 1,
    STACK_COUNT = 2,
};

struct AddrSpan {
    uintptr_t lo, hi;
    uint8_t stack;
};

/* Lock-free readable snapshot of loaded native .so PT_LOAD spans (at most 2 .so's). */
static constexpr size_t MAX_NATIVE_SPANS = 32;
struct NativeSpanTable {
    AddrSpan code[MAX_NATIVE_SPANS];
    uint32_t ncode;
    AddrSpan data[MAX_NATIVE_SPANS];
    uint32_t ndata;
};
static NativeSpanTable g_spans;
static pthread_mutex_t g_native_lock = PTHREAD_MUTEX_INITIALIZER;

struct NativeStack {
    int state;   /* 0 = unprobed, 1 = loaded, -1 = unavailable/failed */
    void *so;
    tt_d3d_native_resolve_fn resolve_fn;
};
static NativeStack g_stacks[STACK_COUNT];

/* Cached EDID buffers keyed by stable monitor id so get_monitor_info returns stable pointers. */
static pthread_mutex_t g_edid_lock = PTHREAD_MUTEX_INITIALIZER;
struct CachedEdid {
    int len;
    uint8_t bytes[1024];
};
static std::unordered_map<uint32_t, CachedEdid *> *edid_cache(void)
{
    using M = std::unordered_map<uint32_t, CachedEdid *>;
    alignas(M) static unsigned char buf[sizeof(M)];
    static auto *m = new (buf) M();
    return m;
}

static bool env_on_flag(const char *name)
{
    const char *v = getenv(name);
    return v && *v && strcmp(v, "0") != 0;
}

static int dll_to_stack(const char *lname)
{
    if (!lname || !*lname) return -1;
    if (!strcmp(lname, "d3d12") || !strcmp(lname, "d3d12core"))
        return STACK_VKD3D;
    if (!strcmp(lname, "dxgi") || !strcmp(lname, "d3d11") || !strcmp(lname, "d3d10core") ||
        !strcmp(lname, "d3d9") || !strcmp(lname, "d3d8"))
        return STACK_DXVK;
    return -1;
}

static const char *const *stack_dlls(int s)
{
    static const char *const dxvk_dlls[] = { "dxgi", "d3d11", "d3d10core", "d3d9", "d3d8", nullptr };
    static const char *const vkd3d_dlls[] = { "d3d12", "d3d12core", nullptr };
    return s == STACK_VKD3D ? vkd3d_dlls : dxvk_dlls;
}

/* Canonical Windows export lists probed via tt_d3d_resolve / dlsym when a .so omits tt_d3d_exports. */
static const char *const *default_dll_exports(const char *dll)
{
    static const char *const ex_dxgi[] = {
        "CreateDXGIFactory", "CreateDXGIFactory1", "CreateDXGIFactory2",
        "DXGIDeclareAdapterRemovalSupport", "DXGIGetDebugInterface1",
        "DXGID3D10CreateDevice", "DXGID3D10RegisterLayers", nullptr
    };
    static const char *const ex_d3d11[] = {
        "D3D11CreateDevice", "D3D11CreateDeviceAndSwapChain",
        "D3D11CoreCreateDevice", "D3D11CoreCreateLayeredDevice",
        "D3D11CoreGetLayeredDeviceSize", "D3D11CoreRegisterLayers",
        "D3D11On12CreateDevice", "CreateDirect3D11DeviceFromDXGIDevice",
        "CreateDirect3D11SurfaceFromDXGISurface", nullptr
    };
    static const char *const ex_d3d10core[] = {
        "D3D10CoreCreateDevice", "D3D10CoreGetSupportedVersions",
        "D3D10CoreGetVersion", "D3D10CoreRegisterLayers", nullptr
    };
    static const char *const ex_d3d9[] = {
        "Direct3DCreate9", "Direct3DCreate9Ex", "Direct3DCreate9On12", "Direct3DCreate9On12Ex",
        "D3DPERF_BeginEvent", "D3DPERF_EndEvent", "D3DPERF_GetStatus",
        "D3DPERF_QueryRepeatFrame", "D3DPERF_SetMarker", "D3DPERF_SetOptions",
        "D3DPERF_SetRegion", "DebugSetLevel", "DebugSetMute",
        "Direct3DShaderValidatorCreate9", "PSGPError", "PSGPSampleTexture", nullptr
    };
    static const char *const ex_d3d8[] = {
        "Direct3DCreate8", "DebugSetMute", "ValidatePixelShader", "ValidateVertexShader", nullptr
    };
    static const char *const ex_d3d12[] = {
        "D3D12CreateDevice", "D3D12GetDebugInterface", "D3D12GetInterface",
        "D3D12CreateRootSignatureDeserializer", "D3D12CreateVersionedRootSignatureDeserializer",
        "D3D12SerializeRootSignature", "D3D12SerializeVersionedRootSignature",
        "D3D12EnableExperimentalFeatures", "D3D12PIXNotifyWakeFromFenceSignal",
        "D3D12PIXReportCounter", "D3D12PIXGpuCaptureNextFrames", nullptr
    };
    static const char *const ex_d3d12core[] = {
        "D3D12GetInterface", "D3D12CreateDevice", "D3D12GetDebugInterface",
        "D3D12CreateRootSignatureDeserializer", "D3D12CreateVersionedRootSignatureDeserializer",
        "D3D12SerializeRootSignature", "D3D12SerializeVersionedRootSignature",
        "D3D12EnableExperimentalFeatures", nullptr
    };
    if (!strcmp(dll, "dxgi")) return ex_dxgi;
    if (!strcmp(dll, "d3d11")) return ex_d3d11;
    if (!strcmp(dll, "d3d10core")) return ex_d3d10core;
    if (!strcmp(dll, "d3d9")) return ex_d3d9;
    if (!strcmp(dll, "d3d8")) return ex_d3d8;
    if (!strcmp(dll, "d3d12")) return ex_d3d12;
    if (!strcmp(dll, "d3d12core")) return ex_d3d12core;
    return nullptr;
}

/* ------------------------------------------------------------------ Host API callbacks (pure SysV) */

static void host_get_window_size(void *hwnd, uint32_t *w, uint32_t *h)
{
    if (w) *w = 0;
    if (h) *h = 0;
    if (!hwnd) return;
    tt_ensure_thread();
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    static gcr_t pGetClientRect;
    gcr_t fn = __atomic_load_n(&pGetClientRect, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (gcr_t)tt_builtin_lookup("user32", "GetClientRect");
        if (fn) __atomic_store_n(&pGetClientRect, fn, __ATOMIC_RELEASE);
    }
    RECT r = {};
    if (fn && fn((HWND)hwnd, &r)) {
        if (w) *w = r.right > r.left ? (uint32_t)(r.right - r.left) : 0u;
        if (h) *h = r.bottom > r.top ? (uint32_t)(r.bottom - r.top) : 0u;
    }
}

static bool host_is_window(void *hwnd)
{
    if (!hwnd) return false;
    tt_ensure_thread();
    typedef BOOL (WINAPI *iw_t)(HWND);
    static iw_t pIsWindow;
    iw_t fn = __atomic_load_n(&pIsWindow, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (iw_t)tt_builtin_lookup("user32", "IsWindow");
        if (fn) __atomic_store_n(&pIsWindow, fn, __ATOMIC_RELEASE);
    }
    return fn && fn((HWND)hwnd) != 0;
}

static bool host_is_minimized(void *hwnd)
{
    if (!hwnd) return false;
    tt_ensure_thread();
    typedef BOOL (WINAPI *ii_t)(HWND);
    static ii_t pIsIconic;
    ii_t fn = __atomic_load_n(&pIsIconic, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (ii_t)tt_builtin_lookup("user32", "IsIconic");
        if (fn) __atomic_store_n(&pIsIconic, fn, __ATOMIC_RELEASE);
    }
    return fn && fn((HWND)hwnd) != 0;
}

static bool host_is_occluded(void *hwnd)
{
    if (!hwnd) return false;
    tt_window *w = tt_window_get((HWND)hwnd);
    if (!w) return false;
    return w->minimized || !w->visible || __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) != 0;
}

static void *host_get_window_monitor(void *hwnd)
{
    tt_ensure_thread();
    typedef HMONITOR (WINAPI *mfw_t)(HWND, DWORD);
    static mfw_t pMonitorFromWindow;
    mfw_t fn = __atomic_load_n(&pMonitorFromWindow, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (mfw_t)tt_builtin_lookup("user32", "MonitorFromWindow");
        if (fn) __atomic_store_n(&pMonitorFromWindow, fn, __ATOMIC_RELEASE);
    }
    return fn ? (void *)fn((HWND)hwnd, 2u /* MONITOR_DEFAULTTONEAREST */) : nullptr;
}

static void *host_enum_monitors(uint32_t index)
{
    int n = tt_wl_monitor_count();
    if ((int)index >= n || index >= (uint32_t)n) return nullptr;
    tt_monitor *m = tt_wl_monitor((int)index);
    if (!m) return nullptr;
    return (void *)(uintptr_t)(0x6D000u + m->id);
}

static int hmon_to_index(void *hmon)
{
    uintptr_t v = (uintptr_t)hmon;
    if (v < 0x6D000u) return -1;
    uint32_t id = (uint32_t)(v - 0x6D000u);
    if ((uintptr_t)id != v - 0x6D000u) return -1;
    return tt_wl_monitor_by_id(id);
}

static bool host_get_monitor_info(void *hmon, uint16_t name32[32], int32_t rect[4],
                                  uint32_t *w, uint32_t *h, uint32_t *hz_num, uint32_t *hz_den,
                                  const uint8_t **edid, size_t *edid_len)
{
    int idx = hmon_to_index(hmon);
    if (idx < 0 || idx >= tt_wl_monitor_count()) return false;
    tt_monitor *m = tt_wl_monitor(idx);
    if (!m) return false;
    int mw = m->emu_w ? m->emu_w : (m->native_w ? m->native_w : m->logical_w);
    int mh = m->emu_h ? m->emu_h : (m->native_h ? m->native_h : m->logical_h);
    if (mw <= 0) mw = 1920;
    if (mh <= 0) mh = 1080;
    if (name32) memcpy(name32, m->device, 32 * sizeof(uint16_t));
    if (rect) {
        tt_ensure_thread();
        RECT mr = tt_user_monitor_rect(idx);
        rect[0] = (int32_t)mr.left;
        rect[1] = (int32_t)mr.top;
        rect[2] = (int32_t)mr.right;
        rect[3] = (int32_t)mr.bottom;
    }
    if (w) *w = (uint32_t)mw;
    if (h) *h = (uint32_t)mh;
    if (hz_num) *hz_num = m->refresh_mhz > 0 ? (uint32_t)m->refresh_mhz : 60000u;
    if (hz_den) *hz_den = 1000u;
    if (edid || edid_len) {
        if (edid) *edid = nullptr;
        if (edid_len) *edid_len = 0;
        tt_display_mon dm = {};
        tt_display_monitor(idx, &dm);
        if (dm.edid_ok && dm.edid_len > 0 && dm.edid_len <= (int)sizeof dm.edid) {
            tt::SysvScopedLock l(g_edid_lock);
            auto *cache = edid_cache();
            auto it = cache->find(m->id);
            CachedEdid *ce = (it != cache->end()) ? it->second : nullptr;
            if (!ce) {
                ce = new (std::nothrow) CachedEdid{};
                if (ce) {
                    ce->len = dm.edid_len;
                    memcpy(ce->bytes, dm.edid, (size_t)dm.edid_len);
                    if (tt::try_hash_insert_probe(*cache)) {
                        (*cache)[m->id] = ce;
                    } else {
                        delete ce;
                        ce = nullptr;
                    }
                }
            }
            if (ce) {
                if (edid) *edid = ce->bytes;
                if (edid_len) *edid_len = (size_t)ce->len;
            }
        }
    }
    return true;
}

typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
typedef BOOL (WINAPI *awre_t)(RECT *, DWORD, BOOL, DWORD);
typedef LONG (WINAPI *gwl_t)(HWND, int);
typedef LONG (WINAPI *swl_t)(HWND, int, LONG);
typedef HMENU (WINAPI *gmenu_t)(HWND);

template <class Fn>
static Fn cached_user32_fn(Fn *slot, const char *name)
{
    Fn fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (Fn)tt_builtin_lookup("user32", name);
        if (fn) __atomic_store_n(slot, fn, __ATOMIC_RELEASE);
    }
    return fn;
}
static swp_t cached_set_window_pos(void) { static swp_t s; return cached_user32_fn(&s, "SetWindowPos"); }
static gwr_t cached_get_window_rect(void) { static gwr_t s; return cached_user32_fn(&s, "GetWindowRect"); }
static awre_t cached_adjust_window_rect_ex(void) { static awre_t s; return cached_user32_fn(&s, "AdjustWindowRectEx"); }
static gwl_t cached_get_window_long_w(void) { static gwl_t s; return cached_user32_fn(&s, "GetWindowLongW"); }
static swl_t cached_set_window_long_w(void) { static swl_t s; return cached_user32_fn(&s, "SetWindowLongW"); }
static gmenu_t cached_get_menu(void) { static gmenu_t s; return cached_user32_fn(&s, "GetMenu"); }

static void host_resize_window(void *hwnd, uint32_t w, uint32_t h)
{
    if (!hwnd) return;
    tt_ensure_thread();
    HWND hw = (HWND)hwnd;
    RECT r = { 0, 0, (LONG)w, (LONG)h };
    if (gwl_t pGwl = cached_get_window_long_w()) {
        DWORD style = (DWORD)pGwl(hw, -16 /* GWL_STYLE */);
        DWORD exstyle = (DWORD)pGwl(hw, -20 /* GWL_EXSTYLE */);
        BOOL has_menu = FALSE;
        /* WS_CHILD | WS_POPUP is top-level (can have a menu bar), matching tt_is_child_style. */
        if ((style & (0x40000000u | 0x80000000u)) != 0x40000000u) {
            if (gmenu_t pGm = cached_get_menu(); pGm && pGm(hw) != nullptr)
                has_menu = TRUE;
        }
        if (awre_t pAdj = cached_adjust_window_rect_ex())
            pAdj(&r, style, has_menu, exstyle);
    }
    if (swp_t fn = cached_set_window_pos())
        fn(hw, nullptr, 0, 0, (int)(r.right - r.left), (int)(r.bottom - r.top),
           0x0002u /* SWP_NOMOVE */ | 0x0004u /* SWP_NOZORDER */ | 0x0010u /* SWP_NOACTIVATE */);
}

static bool host_set_fullscreen(void *hwnd, void *hmon, bool enter,
                                uint32_t w, uint32_t h, uint32_t hz_num, uint32_t hz_den)
{
    (void)hz_num; (void)hz_den;
    tt_ensure_thread();
    int mi = hmon ? hmon_to_index(hmon) : (hwnd ? hmon_to_index(host_get_window_monitor(hwnd)) : -1);
    return tt_user_set_fullscreen((HWND)hwnd, mi, enter, (int)w, (int)h);
}

static void host_wait_vblank(void *hmon)
{
    int idx = hmon ? hmon_to_index(hmon) : 0;
    if (idx < 0 || idx >= tt_wl_monitor_count()) idx = 0;
    tt_vblank_wait(idx, tt_vblank_now());
}

static bool host_get_window_style(void *hwnd, int32_t *style, int32_t *exstyle)
{
    if (!hwnd) return false;
    tt_ensure_thread();
    gwl_t fn = cached_get_window_long_w();
    if (!fn || !host_is_window(hwnd)) return false;
    if (style) *style = (int32_t)fn((HWND)hwnd, -16 /* GWL_STYLE */);
    if (exstyle) *exstyle = (int32_t)fn((HWND)hwnd, -20 /* GWL_EXSTYLE */);
    return true;
}

static void host_set_window_style(void *hwnd, int32_t style, int32_t exstyle)
{
    if (!hwnd) return;
    tt_ensure_thread();
    swl_t fn = cached_set_window_long_w();
    if (!fn) return;
    fn((HWND)hwnd, -16 /* GWL_STYLE */, (LONG)style);
    fn((HWND)hwnd, -20 /* GWL_EXSTYLE */, (LONG)exstyle);
}

static bool host_get_window_rect(void *hwnd, int32_t rect[4])
{
    if (!hwnd || !rect) return false;
    tt_ensure_thread();
    gwr_t fn = cached_get_window_rect();
    RECT r = {};
    if (!fn || !fn((HWND)hwnd, &r)) return false;
    rect[0] = (int32_t)r.left;
    rect[1] = (int32_t)r.top;
    rect[2] = (int32_t)r.right;
    rect[3] = (int32_t)r.bottom;
    return true;
}

static void host_set_window_rect(void *hwnd, int32_t x, int32_t y, int32_t w, int32_t h,
                                 bool topmost, bool restore_coords)
{
    if (!hwnd) return;
    tt_ensure_thread();
    swp_t fn = cached_set_window_pos();
    if (!fn) return;
    UINT flags = 0x0020u /* SWP_FRAMECHANGED */ | 0x0010u /* SWP_NOACTIVATE */;
    if (!restore_coords) flags |= 0x0001u /* SWP_NOSIZE */ | 0x0002u /* SWP_NOMOVE */;
    HWND after = topmost ? (HWND)(LONG_PTR)-1 /* HWND_TOPMOST */ : (HWND)(LONG_PTR)-2 /* HWND_NOTOPMOST */;
    fn((HWND)hwnd, after, (int)x, (int)y, (int)w, (int)h, flags);
}

static void host_set_event(void *hEvent)
{
    if (!hEvent) return;
    tt_ensure_thread();
    typedef BOOL (WINAPI *se_t)(HANDLE);
    static se_t pSetEvent;
    se_t fn = __atomic_load_n(&pSetEvent, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (se_t)tt_builtin_lookup("kernel32", "SetEvent");
        if (fn) __atomic_store_n(&pSetEvent, fn, __ATOMIC_RELEASE);
    }
    if (fn) fn((HANDLE)hEvent);
}

static void *host_create_semaphore(int32_t init, int32_t max)
{
    tt_ensure_thread();
    typedef HANDLE (WINAPI *cs_t)(void *, LONG, LONG, LPCWSTR);
    static cs_t pCreateSemaphoreW;
    cs_t fn = __atomic_load_n(&pCreateSemaphoreW, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (cs_t)tt_builtin_lookup("kernel32", "CreateSemaphoreW");
        if (fn) __atomic_store_n(&pCreateSemaphoreW, fn, __ATOMIC_RELEASE);
    }
    return fn ? (void *)fn(nullptr, (LONG)init, (LONG)max, nullptr) : nullptr;
}

static void host_release_semaphore(void *hSem, int32_t count)
{
    if (!hSem) return;
    tt_ensure_thread();
    typedef BOOL (WINAPI *rs_t)(HANDLE, LONG, LONG *);
    static rs_t pReleaseSemaphore;
    rs_t fn = __atomic_load_n(&pReleaseSemaphore, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (rs_t)tt_builtin_lookup("kernel32", "ReleaseSemaphore");
        if (fn) __atomic_store_n(&pReleaseSemaphore, fn, __ATOMIC_RELEASE);
    }
    if (fn) fn((HANDLE)hSem, (LONG)count, nullptr);
}

static void host_close_handle(void *h)
{
    if (!h) return;
    tt_ensure_thread();
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static ch_t pCloseHandle;
    ch_t fn = __atomic_load_n(&pCloseHandle, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
        if (fn) __atomic_store_n(&pCloseHandle, fn, __ATOMIC_RELEASE);
    }
    if (fn) fn((HANDLE)h);
}

static void *host_duplicate_handle(void *h, uint32_t access)
{
    if (!h) return nullptr;
    tt_ensure_thread();
    HANDLE self = (HANDLE)(LONG_PTR)-1;
    HANDLE dup = nullptr;
    DWORD opts = access == 0 ? 2u /* DUPLICATE_SAME_ACCESS */ : 0u;
    if (!tt_duplicate_handle_internal(self, (HANDLE)h, self, &dup, (DWORD)access, FALSE, opts))
        return nullptr;
    return (void *)dup;
}

static bool host_wait_handle(void *h, uint32_t timeout_ms)
{
    if (!h) return false;
    tt_ensure_thread();
    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    static wfso_t pWaitForSingleObject;
    wfso_t fn = __atomic_load_n(&pWaitForSingleObject, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (wfso_t)tt_builtin_lookup("kernel32", "WaitForSingleObject");
        if (fn) __atomic_store_n(&pWaitForSingleObject, fn, __ATOMIC_RELEASE);
    }
    return fn && fn((HANDLE)h, (DWORD)timeout_ms) == 0u /* WAIT_OBJECT_0 */;
}

static int32_t host_create_dxgi_factory1(const void *iid, void **out)
{
    if (!iid || !out) return (int32_t)0x80070057u; /* E_INVALIDARG */
    if (!tt_mem_readable(iid, 16) || !tt_probe_out_ptr_ms(out)) return (int32_t)0x80004003u; /* E_POINTER */
    tt_ensure_thread();
    DWORD err = 0;
    tt_module *m = tt_load_library("dxgi.dll", &err);
    if (!m) return (int32_t)0x80004005u; /* E_FAIL */
    typedef HRESULT (WINAPI *cdf1_t)(const void *, void **);
    cdf1_t fn = (cdf1_t)tt_get_proc_address(m, "CreateDXGIFactory1", 0);
    if (!fn) return (int32_t)0x80004001u; /* E_NOTIMPL */
    return (int32_t)fn(iid, out);
}

static bool host_get_env(const char *name, char *buf, size_t cap)
{
    if (!name || !*name) return false;
    tt_ensure_thread();
    char *win_val = tt_env_get(name);
    const char *val = win_val ? win_val : getenv(name);
    if (!val) return false;
    if (buf && cap) snprintf(buf, cap, "%s", val);
    free(win_val);
    return true;
}

static bool host_get_exe_name(char *buf, size_t cap)
{
    if (!buf || !cap) return false;
    buf[0] = 0;
    if (!tt_main_module) return false;
    if (tt_main_module->win_path && tt_main_module->win_path[0]) {
        const WCHAR *wp = tt_main_module->win_path;
        const WCHAR *base = wp;
        for (const WCHAR *p = wp; *p; p++)
            if (*p == '\\' || *p == '/') base = p + 1;
        char *u = tt_w2u(base, -1);
        if (u && *u) {
            snprintf(buf, cap, "%s", u);
            free(u);
            return true;
        }
        free(u);
    }
    if (tt_main_module->name[0]) {
        snprintf(buf, cap, "%s", tt_main_module->name);
        return true;
    }
    return false;
}

static tt_d3d_host_api make_host_api(void)
{
    tt_d3d_host_api api = {};
    api.abi_version          = TT_D3D_HOST_ABI_VERSION;
    api.struct_size          = (uint32_t)sizeof(tt_d3d_host_api);
    api.vk_host_gipa         = tt_vk_host_gipa;
    api.vk_host_gdpa         = tt_vk_host_gdpa;
    api.vk_guest_gipa_winapi = tt_vk_guest_gipa_ptr();
    api.create_hwnd_surface  = tt_vk_host_create_hwnd_surface;
    api.get_window_size      = host_get_window_size;
    api.is_window            = host_is_window;
    api.is_minimized         = host_is_minimized;
    api.is_occluded          = host_is_occluded;
    api.get_window_monitor   = host_get_window_monitor;
    api.enum_monitors        = host_enum_monitors;
    api.get_monitor_info     = host_get_monitor_info;
    api.set_fullscreen       = host_set_fullscreen;
    api.resize_window        = host_resize_window;
    api.set_event            = host_set_event;
    api.create_semaphore     = host_create_semaphore;
    api.release_semaphore    = host_release_semaphore;
    api.close_handle         = host_close_handle;
    api.duplicate_handle     = host_duplicate_handle;
    api.d3dkmt_share_fd      = tt_d3dkmt_host_share_fd;
    api.d3dkmt_open_fd       = tt_d3dkmt_host_open_fd;
    api.d3dkmt_release_kmt   = tt_d3dkmt_host_release_kmt;
    api.create_dxgi_factory1 = host_create_dxgi_factory1;
    api.get_env              = host_get_env;
    api.get_exe_name         = host_get_exe_name;
    api.wait_vblank          = host_wait_vblank;
    api.get_window_style     = host_get_window_style;
    api.set_window_style     = host_set_window_style;
    api.get_window_rect      = host_get_window_rect;
    api.set_window_rect      = host_set_window_rect;
    api.wait_handle          = host_wait_handle;
    api.d3dkmt_share_fd_ex   = tt_d3dkmt_host_share_fd_ex;
    api.d3dkmt_open_nt_handle_from_name = tt_d3dkmt_host_open_nt_handle_from_name;
    return api;
}

/* Record PF_X (code) and non-PF_X (hookable COM vtable/data) PT_LOAD segments of a dlopen'd .so. */
static void record_so_spans_locked(const void *any_sym, uint8_t stack_idx)
{
    uint32_t nc = __atomic_load_n(&g_spans.ncode, __ATOMIC_RELAXED);
    uint32_t nd = __atomic_load_n(&g_spans.ndata, __ATOMIC_RELAXED);
    struct dl_find_object o;
    if (!any_sym || _dl_find_object((void *)any_sym, &o) != 0) return;
    uintptr_t map_lo = (uintptr_t)o.dlfo_map_start;
    uintptr_t map_hi = (uintptr_t)o.dlfo_map_end;
    if (!map_lo || map_hi <= map_lo) return;
    size_t map_len = map_hi - map_lo;
    ElfW(Ehdr) eh;
    if (map_len < sizeof eh || !tt_peek_copy(&eh, (const void *)map_lo, sizeof eh)) return;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != (TT_64 ? ELFCLASS64 : ELFCLASS32)) return;
    if (eh.e_phentsize != sizeof(ElfW(Phdr)) || !eh.e_phnum || eh.e_phnum > 256) return;
    if ((uint64_t)eh.e_phoff > (uint64_t)map_len) return;
    size_t ph_off = (size_t)eh.e_phoff;
    size_t ph_bytes = (size_t)eh.e_phnum * sizeof(ElfW(Phdr));
    if (ph_bytes > map_len - ph_off) return;
    const uint8_t *ph_base = (const uint8_t *)map_lo + ph_off;
    uintptr_t min_vaddr = ~(uintptr_t)0;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
        ElfW(Phdr) ph;
        if (!tt_peek_copy(&ph, ph_base + (size_t)i * sizeof ph, sizeof ph)) return;
        if (ph.p_type == PT_LOAD && ph.p_memsz) {
            uintptr_t vlo = (uintptr_t)ph.p_vaddr & ~(uintptr_t)0xFFF;
            if (vlo < min_vaddr) min_vaddr = vlo;
        }
    }
    if (min_vaddr == ~(uintptr_t)0) return;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
        ElfW(Phdr) ph;
        if (!tt_peek_copy(&ph, ph_base + (size_t)i * sizeof ph, sizeof ph)) return;
        if (ph.p_type != PT_LOAD || !ph.p_memsz || (uintptr_t)ph.p_vaddr < min_vaddr) continue;
        uintptr_t off = (uintptr_t)ph.p_vaddr - min_vaddr;
        if (off >= map_len) continue;
        uintptr_t raw_lo = map_lo + off;
        uintptr_t slo = raw_lo & ~(uintptr_t)0xFFF;
        uintptr_t raw_hi = raw_lo + (uintptr_t)ph.p_memsz;
        if (raw_hi < raw_lo || raw_hi > map_hi) raw_hi = map_hi;
        uintptr_t shi = (raw_hi + 0xFFFu) & ~(uintptr_t)0xFFF;
        if (shi > map_hi) shi = map_hi;
        if (shi <= slo) continue;
        if (ph.p_flags & PF_X) {
            if (nc < MAX_NATIVE_SPANS) g_spans.code[nc++] = { slo, shi, stack_idx };
        } else {
            if (nd < MAX_NATIVE_SPANS) g_spans.data[nd++] = { slo, shi, stack_idx };
        }
    }
    __atomic_store_n(&g_spans.ncode, nc, __ATOMIC_RELEASE);
    __atomic_store_n(&g_spans.ndata, nd, __ATOMIC_RELEASE);
}

static std::string native_so_path(int s)
{
    const char *override_var = (s == STACK_VKD3D) ? "TITANIA_NATIVE_VKD3D_PATH" : "TITANIA_NATIVE_DXVK_PATH";
    if (const char *p = getenv(override_var); p && *p)
        return p;
    const char *b = getenv("TITANIA_BUNDLED");
    if (b && !strcmp(b, "0"))
        return "";
    if (s == STACK_VKD3D)
        return tt_bundled_path(TT_64 ? "vkd3d-proton/native/x86_64/libtitania_vkd3d_proton.so"
                                     : "vkd3d-proton/native/i386/libtitania_vkd3d_proton.so");
    return tt_bundled_path(TT_64 ? "dxvk/native/x86_64/libtitania_dxvk.so"
                                 : "dxvk/native/i386/libtitania_dxvk.so");
}

static bool stack_toggle_enabled(int s)
{
    return env_on_flag(s == STACK_VKD3D ? "TITANIA_NATIVE_VKD3D" : "TITANIA_NATIVE_DXVK");
}

static bool dll_blocked_by_proton_no(const char *lname)
{
    if (!strcmp(lname, "d3d11") && env_on_flag("PROTON_NO_D3D11")) return true;
    if (!strcmp(lname, "d3d10core") && env_on_flag("PROTON_NO_D3D10")) return true;
    return false;
}

static bool load_stack_if_enabled(int s)
{
    if (s < 0 || s >= STACK_COUNT) return false;
    if (!stack_toggle_enabled(s)) return false;
    int st = __atomic_load_n(&g_stacks[s].state, __ATOMIC_ACQUIRE);
    if (st != 0) return st > 0;

    std::string path = native_so_path(s);

    tt::SysvScopedLock lk(g_native_lock);
    st = __atomic_load_n(&g_stacks[s].state, __ATOMIC_RELAXED);
    if (st != 0) return st > 0;

    const char *tag = (s == STACK_VKD3D) ? "vkd3d-proton" : "dxvk";
    const char *init_sym = (s == STACK_VKD3D) ? "tt_vkd3d_init" : "tt_dxvk_init";
    if (path.empty() || access(path.c_str(), R_OK) != 0) {
        TT_TRACE("d3d_native: %s native .so not found (%s), falling back to PE\n", tag, path.empty() ? "disabled" : path.c_str());
        __atomic_store_n(&g_stacks[s].state, -1, __ATOMIC_RELEASE);
        return false;
    }

    tt_nosuspend_enter();
    void *so = dlopen(path.c_str(), RTLD_LOCAL | RTLD_NOW);
    tt_nosuspend_leave();
    if (!so) {
        tt_log("d3d_native: dlopen(%s) failed (%s); falling back to PE\n", path.c_str(), dlerror());
        __atomic_store_n(&g_stacks[s].state, -1, __ATOMIC_RELEASE);
        return false;
    }

    auto init_fn = (tt_d3d_native_init_fn)dlsym(so, init_sym);
    if (!init_fn) {
        tt_log("d3d_native: %s missing %s; falling back to PE\n", path.c_str(), init_sym);
        tt_nosuspend_enter();
        dlclose(so);
        tt_nosuspend_leave();
        __atomic_store_n(&g_stacks[s].state, -1, __ATOMIC_RELEASE);
        return false;
    }

    tt_d3d_host_api api = make_host_api();
    int rc = init_fn(&api);
    if (rc != 0) {
        tt_log("d3d_native: %s %s() returned %d (ABI mismatch or init failure); falling back to PE\n",
               path.c_str(), init_sym, rc);
        tt_nosuspend_enter();
        dlclose(so);
        tt_nosuspend_leave();
        __atomic_store_n(&g_stacks[s].state, -1, __ATOMIC_RELEASE);
        return false;
    }

    /* Publish PF_X and hookable-data PT_LOAD spans only after init_fn succeeds (never before dlclose). */
    record_so_spans_locked((const void *)init_fn, (uint8_t)s);

    auto resolve_fn = (tt_d3d_native_resolve_fn)dlsym(so, "tt_d3d_resolve");
    auto exports_fn = (tt_d3d_native_exports_fn)dlsym(so, "tt_d3d_exports");

    /* Register dynamic tt_export_table per DLL in this stack so loader.cpp builds full
     * synthetic PE images with 16-byte hookable x64 thunk prologues automatically. */
    for (const char *const *dp = stack_dlls(s); *dp; dp++) {
        const char *dll = *dp;
        const char *const *names = exports_fn ? exports_fn(dll) : nullptr;
        if (!names) names = default_dll_exports(dll);
        if (!names) continue;
        std::vector<tt_export> exs;
        bool oom = false;
        for (size_t i = 0; names[i]; i++) {
            void *fn = resolve_fn ? resolve_fn(dll, names[i]) : dlsym(so, names[i]);
            if (fn) {
                if (!tt::try_vec_grow(exs, exs.size() + 1)) {
                    oom = true;
                    break;
                }
                exs.push_back({ names[i], fn });
            }
        }
        if (oom || exs.empty()) continue;
        auto *arr = (tt_export *)malloc(exs.size() * sizeof(tt_export));
        auto *tab = (tt_export_table *)calloc(1, sizeof(tt_export_table));
        if (!arr || !tab) {
            free(arr);
            free(tab);
            continue;
        }
        memcpy(arr, exs.data(), exs.size() * sizeof(tt_export));
        tab->dll = dll;
        tab->exports = arr;
        tab->count = exs.size();
        tt_register_exports(tab);
    }

    g_stacks[s].so = so;
    g_stacks[s].resolve_fn = resolve_fn;
    __atomic_store_n(&g_stacks[s].state, 1, __ATOMIC_RELEASE);
    TT_TRACE("d3d_native: loaded %s from %s\n", tag, path.c_str());
    return true;
}

} /* namespace */

/* ------------------------------------------------------------------ Titania internal hooks */

extern bool tt_d3d_native_override_is_native_only(const char *lname);   /* src/loader_builtin.cpp */

static bool parse_dll_lname(const char *fname, char *lname, size_t cap)
{
    if (!fname || !*fname) return false;
    size_t i = 0;
    for (; fname[i] && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)fname[i];
        lname[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
    }
    lname[i] = 0;
    if (i > 4 && !strcmp(lname + i - 4, ".dll")) lname[i - 4] = 0;
    return lname[0] != 0;
}

/* Called by loader_builtin.cpp::builtin_group(lname, present).
 * Returns isolated per-DLL builtin group name when native D3D .so is active for lname, else nullptr. */
const char *tt_d3d_native_builtin_group(const char *lname, bool present)
{
    int s = dll_to_stack(lname);
    if (s < 0) return nullptr;
    if (!present) return lname;   /* always a known conditional builtin name so tt_builtin_image_at recognizes on-disk images across toggles */
    if (dll_blocked_by_proton_no(lname)) return nullptr;
    if (!load_stack_if_enabled(s)) return nullptr;
    return lname;
}

/* Lightweight check (no dlopen) for proton.cpp startup prefix staging hygiene: true if native mode
 * is toggled on for fname, not blocked by PROTON_NO_* / =n override, and the .so file exists. */
bool tt_d3d_native_configured_for(const char *fname)
{
    char lname[32];
    if (!parse_dll_lname(fname, lname, sizeof lname)) return false;
    int s = dll_to_stack(lname);
    if (s < 0 || dll_blocked_by_proton_no(lname) || tt_d3d_native_override_is_native_only(lname)) return false;
    if (!stack_toggle_enabled(s)) return false;
    int st = __atomic_load_n(&g_stacks[s].state, __ATOMIC_ACQUIRE);
    if (st < 0) return false;
    if (st > 0) return true;
    std::string path = native_so_path(s);
    return !path.empty() && access(path.c_str(), R_OK) == 0;
}

/* Runtime check (loads .so + verifies ABI) for proton.cpp::tt_proton_search: returns true iff the
 * native .so is active for fname (so PE fallback is skipped; on dlopen/ABI failure returns false
 * so PE fallback runs transparently). */
bool tt_d3d_native_handles_dll(const char *fname)
{
    char lname[32];
    if (!parse_dll_lname(fname, lname, sizeof lname)) return false;
    int s = dll_to_stack(lname);
    if (s < 0 || dll_blocked_by_proton_no(lname) || tt_d3d_native_override_is_native_only(lname)) return false;
    return load_stack_if_enabled(s);
}

/* Called by loader_builtin.cpp as a dynamic fallback for GetProcAddress on active native D3D DLLs. */
void *tt_d3d_native_resolve_sym(const char *lname, const char *sym)
{
    if (!lname || !sym || sym[0] == '#') return nullptr;
    int s = dll_to_stack(lname);
    if (s < 0 || __atomic_load_n(&g_stacks[s].state, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    tt_d3d_native_resolve_fn rfn = g_stacks[s].resolve_fn;
    if (rfn) return rfn(lname, sym);
    if (!g_stacks[s].so) return nullptr;
    tt::NoSuspend ns;
    return dlsym(g_stacks[s].so, sym);
}

/* Lock-free check for loader.cpp::is_code(fn) / tt_code_callable(p): true if fn lies inside a loaded native D3D .so PF_X segment. */
WINAPI __attribute__((no_stack_protector)) bool tt_d3d_native_is_code(const void *p)
{
    uint32_t n = __atomic_load_n(&g_spans.ncode, __ATOMIC_ACQUIRE);
    if (!n) return false;
    uintptr_t a = (uintptr_t)p;
    for (uint32_t i = 0; i < n; i++)
        if (a >= g_spans.code[i].lo && a < g_spans.code[i].hi) return true;
    return false;
}

/* Lock-free check for kernel32_vm.cpp::VirtualProtect (Trap 5): true if [lo, hi) lies completely
 * inside a loaded native D3D .so non-executable PT_LOAD segment (.rodata/.data.rel.ro/.data). */
bool tt_d3d_native_is_hookable_data(uintptr_t lo, uintptr_t hi)
{
    uint32_t n = __atomic_load_n(&g_spans.ndata, __ATOMIC_ACQUIRE);
    if (!n || hi <= lo) return false;
    for (uint32_t i = 0; i < n; i++)
        if (lo >= g_spans.data[i].lo && hi <= g_spans.data[i].hi) return true;
    return false;
}

/* Lock-free check (safe under tt_loader_lock) for dcomp.cpp COM vtable hooks: true iff fname is
 * served by an active native D3D .so whose non-exec PT_LOAD owns slot_addr and PF_X owns fn. */
bool tt_d3d_native_owns_vtable_slot(const char *fname, const void *slot_addr, const void *fn)
{
    if (!slot_addr || !fn) return false;
    char lname[32];
    if (!parse_dll_lname(fname, lname, sizeof lname)) return false;
    int s = dll_to_stack(lname);
    if (s < 0 || __atomic_load_n(&g_stacks[s].state, __ATOMIC_ACQUIRE) <= 0) return false;
    uintptr_t lo = (uintptr_t)slot_addr;
    uintptr_t hi = lo + sizeof(void *);
    if (hi <= lo) return false;
    uint32_t nd = __atomic_load_n(&g_spans.ndata, __ATOMIC_ACQUIRE);
    bool data_ok = false;
    for (uint32_t i = 0; i < nd; i++) {
        if (g_spans.data[i].stack == (uint8_t)s && lo >= g_spans.data[i].lo && hi <= g_spans.data[i].hi) {
            data_ok = true;
            break;
        }
    }
    if (!data_ok) return false;
    uintptr_t a = (uintptr_t)fn;
    uint32_t nc = __atomic_load_n(&g_spans.ncode, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < nc; i++)
        if (g_spans.code[i].stack == (uint8_t)s && a >= g_spans.code[i].lo && a < g_spans.code[i].hi) return true;
    return false;
}
