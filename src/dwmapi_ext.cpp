/*
 * dwmapi_ext.cpp: additional Desktop Window Manager API exports (thumbnails, iconic bitmaps,
 * MIL content attachment, transport/graphics-stream queries, composition toggle, touch contacts).
 */
#include "titania.h"
#include "util/stdcall_takes.h"
#include "util/k32_alloc.h"
#include "util/locked_copy.h"
#include "user.h"
#include "xwindow.h"
#include "com.h"
#include <list>
#include <pthread.h>
#include <unordered_map>
#include <unordered_set>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

namespace {

constexpr LONG DWM_S_OK = 0;
constexpr LONG DWM_E_INVALIDARG = (LONG)0x80070057;
constexpr LONG DWM_E_HANDLE = (LONG)0x80070006;
constexpr LONG DWM_E_COMPOSITIONDISABLED = (LONG)0x80263001;

#pragma pack(push, 1)
struct DWM_THUMBNAIL_PROPERTIES_ {
    DWORD dwFlags;
    RECT rcDestination;
    RECT rcSource;
    BYTE opacity;
    BOOL fVisible;
    BOOL fSourceClientAreaOnly;
};
#pragma pack(pop)
static_assert(sizeof(DWM_THUMBNAIL_PROPERTIES_) == 45, "DWM_THUMBNAIL_PROPERTIES layout");

struct MilMatrix3x2D_ {
    double S_11, S_12, S_21, S_22, DX, DY;
};
static_assert(sizeof(MilMatrix3x2D_) == 48, "MilMatrix3x2D layout");

struct thumb_entry {
    HWND dest;
    HWND src;
    DWM_THUMBNAIL_PROPERTIES_ props;
};

struct iconic_entry {
    HANDLE thumb_bmp = nullptr;
    DWORD thumb_flags = 0;
    HANDLE preview_bmp = nullptr;
    POINT preview_pt = {};
    bool has_preview_pt = false;
    DWORD preview_flags = 0;
};

pthread_mutex_t dwm_lock = PTHREAD_MUTEX_INITIALIZER;
uintptr_t next_thumb_id = 0x44570001u;
std::unordered_map<HANDLE, thumb_entry> thumbs;
std::unordered_map<HWND, iconic_entry> iconics;
std::unordered_set<HWND> mil_attached;
std::list<DWORD> contact_modes_lru;
std::unordered_map<DWORD, std::pair<DWORD, std::list<DWORD>::iterator>> contact_modes;
std::unordered_set<void *> g_dwm_sds;
DWORD g_dwm_assessment_usage = 0;
uint32_t g_dwm_hwnd_live = 0;
void dwm_sync_hwnd_live_locked();

bool is_valid_bitmap(HANDLE hbmp)
{
    if (!hbmp) return false;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot_;
    auto fn = (got_t)tt_cached_builtin(&slot_, "gdi32", "GetObjectType");
    return fn && fn(hbmp) == 7 /* OBJ_BITMAP */;
}

/* Fixed local graphics stream client UUID for stream 0 */
const GUID local_mil_client_uuid = { 0x64776d63, 0x7469, 0x4100, { 0x80, 0x01, 0x74, 0x69, 0x74, 0x61, 0x6e, 0x69 } };

} // namespace

static WINAPI LONG tt_DwmAttachMilContent(HWND hwnd)
{
    if (!tt_window_get(hwnd)) return DWM_E_COMPOSITIONDISABLED;
    tt::ScopedLock l(dwm_lock);
    mil_attached.insert(hwnd);
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmDetachMilContent(HWND hwnd)
{
    if (!tt_window_get(hwnd)) return DWM_E_COMPOSITIONDISABLED;
    tt::ScopedLock l(dwm_lock);
    mil_attached.erase(hwnd);
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmEnableComposition(UINT uCompositionAction)
{
    /* Windows 8+: DWM composition is always enabled and DwmEnableComposition is a no-op returning S_OK. */
    (void)uCompositionAction;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmGetGraphicsStreamClient(UINT uIndex, GUID *pClientUuid)
{
    if (!pClientUuid || !tt_mem_writable(pClientUuid, sizeof(GUID))) return DWM_E_COMPOSITIONDISABLED;
    if (uIndex != 0) return DWM_E_COMPOSITIONDISABLED;
    *pClientUuid = local_mil_client_uuid;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmGetGraphicsStreamTransformHint(UINT uIndex, MilMatrix3x2D_ *pTransform)
{
    (void)uIndex; (void)pTransform;
    return DWM_E_COMPOSITIONDISABLED;
}

static WINAPI LONG tt_DwmGetTransportAttributes(BOOL *pfIsRemoting, BOOL *pfIsConnected, DWORD *pDwGeneration)
{
    if (!pfIsRemoting && !pfIsConnected && !pDwGeneration) return DWM_E_INVALIDARG;
    if (pfIsRemoting) {
        if (!tt_mem_writable(pfIsRemoting, sizeof(BOOL))) return DWM_E_INVALIDARG;
        *pfIsRemoting = FALSE;
    }
    if (pfIsConnected) {
        if (!tt_mem_writable(pfIsConnected, sizeof(BOOL))) return DWM_E_INVALIDARG;
        *pfIsConnected = TRUE;
    }
    if (pDwGeneration) {
        if (!tt_mem_writable(pDwGeneration, sizeof(DWORD))) return DWM_E_INVALIDARG;
        *pDwGeneration = 2;
    }
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmInvalidateIconicBitmaps(HWND hwnd)
{
    if (!hwnd) return DWM_E_INVALIDARG;
    if (!tt_window_get(hwnd)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return DWM_E_INVALIDARG; }
    tt::ScopedLock l(dwm_lock);
    iconics.erase(hwnd);
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmRegisterThumbnail(HWND hwndDest, HWND hwndSrc, HANDLE *phThumbnailId)
{
    bool out_ok = phThumbnailId && tt_mem_writable(phThumbnailId, sizeof(HANDLE));
    if (out_ok) *phThumbnailId = nullptr;
    tt_window *wd = hwndDest ? tt_window_get(hwndDest) : nullptr;
    bool src_ok = hwndSrc && (tt_window_get(hwndSrc) || tt_xwin_owner(hwndSrc, NULL));
    if (!wd || !src_ok) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return DWM_E_INVALIDARG; }
    if (!out_ok || hwndDest == hwndSrc) return DWM_E_INVALIDARG;
    HANDLE id = nullptr;
    {
        tt::ScopedLock l(dwm_lock);
        id = (HANDLE)(next_thumb_id++);
        thumb_entry te = {};
        te.dest = hwndDest;
        te.src = hwndSrc;
        te.props.opacity = 255;
        te.props.fVisible = TRUE;
        thumbs[id] = te;
        dwm_sync_hwnd_live_locked();
    }
    memcpy(phThumbnailId, &id, sizeof id);
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmUnregisterThumbnail(HANDLE hThumbnailId)
{
    if (!hThumbnailId) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    auto it = thumbs.find(hThumbnailId);
    if (it == thumbs.end()) return DWM_E_INVALIDARG;
    thumbs.erase(it);
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmUpdateThumbnailProperties(HANDLE hThumbnailId, const DWM_THUMBNAIL_PROPERTIES_ *ptnProperties)
{
    if (!hThumbnailId || !ptnProperties || !tt_mem_readable(ptnProperties, sizeof(DWM_THUMBNAIL_PROPERTIES_)))
        return DWM_E_INVALIDARG;
    DWM_THUMBNAIL_PROPERTIES_ in;
    memcpy(&in, ptnProperties, sizeof in);
    tt::ScopedLock l(dwm_lock);
    auto it = thumbs.find(hThumbnailId);
    if (it == thumbs.end()) return DWM_E_INVALIDARG;
    DWM_THUMBNAIL_PROPERTIES_ &dst = it->second.props;
    DWORD f = in.dwFlags;
    dst.dwFlags |= f;
    if (f & 0x01u /* DWM_TNP_RECTDESTINATION */) dst.rcDestination = in.rcDestination;
    if (f & 0x02u /* DWM_TNP_RECTSOURCE */) dst.rcSource = in.rcSource;
    if (f & 0x04u /* DWM_TNP_OPACITY */) dst.opacity = in.opacity;
    if (f & 0x08u /* DWM_TNP_VISIBLE */) dst.fVisible = in.fVisible;
    if (f & 0x10u /* DWM_TNP_SOURCECLIENTAREAONLY */) dst.fSourceClientAreaOnly = in.fSourceClientAreaOnly;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmSetIconicLivePreviewBitmap(HWND hwnd, HANDLE hbmp, const POINT *pptClient, DWORD dwSITFlags)
{
    if (!hwnd || !hbmp) return DWM_E_INVALIDARG;
    if (!tt_window_get(hwnd)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return DWM_E_INVALIDARG;
    }
    if (!is_valid_bitmap(hbmp) || (dwSITFlags & ~1u)) return DWM_E_INVALIDARG;
    POINT pt = {};
    if (pptClient) {
        if (!tt_mem_readable(pptClient, sizeof(POINT))) return DWM_E_INVALIDARG;
        pt = *pptClient;
    }
    tt::ScopedLock l(dwm_lock);
    iconic_entry &ie = iconics[hwnd];
    ie.preview_bmp = hbmp;
    ie.preview_pt = pt;
    ie.has_preview_pt = pptClient != nullptr;
    ie.preview_flags = dwSITFlags;
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmSetIconicThumbnail(HWND hwnd, HANDLE hbmp, DWORD dwSITFlags)
{
    if (!hwnd || !hbmp) return DWM_E_INVALIDARG;
    if (!tt_window_get(hwnd)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return DWM_E_INVALIDARG;
    }
    if (!is_valid_bitmap(hbmp) || (dwSITFlags & ~1u)) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    iconic_entry &ie = iconics[hwnd];
    ie.thumb_bmp = hbmp;
    ie.thumb_flags = dwSITFlags;
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmShowContact(DWORD dwPointerID, DWORD eShowContact)
{
    tt::ScopedLock l(dwm_lock);
    auto it = contact_modes.find(dwPointerID);
    if (it != contact_modes.end()) {
        it->second.first = eShowContact;
        contact_modes_lru.splice(contact_modes_lru.end(), contact_modes_lru, it->second.second);
    } else {
        if (contact_modes.size() >= 256 && !contact_modes_lru.empty()) {
            contact_modes.erase(contact_modes_lru.front());
            contact_modes_lru.pop_front();
        }
        contact_modes_lru.push_back(dwPointerID);
        contact_modes.emplace(dwPointerID, std::make_pair(eShowContact, std::prev(contact_modes_lru.end())));
    }
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmQueryThumbnailSourceSize(HANDLE hThumbnailId, SIZE *pSize)
{
    if (!hThumbnailId || !pSize || !tt_mem_writable(pSize, sizeof(SIZE))) return DWM_E_INVALIDARG;
    HWND src = nullptr;
    {
        tt::ScopedLock l(dwm_lock);
        auto it = thumbs.find(hThumbnailId);
        if (it == thumbs.end()) return DWM_E_INVALIDARG;
        src = it->second.src;
    }
    if (!tt_window_get(src) && !tt_xwin_owner(src, NULL)) return DWM_E_HANDLE;
    RECT rc = {};
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    static void *s_;
    auto gwr = (gwr_t)tt_cached_builtin(&s_, "user32", "GetWindowRect");
    if (gwr && gwr(src, &rc)) {
        pSize->cx = rc.right - rc.left;
        pSize->cy = rc.bottom - rc.top;
    } else {
        pSize->cx = 0;
        pSize->cy = 0;
    }
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmModifyPreviousDxFrameDuration(HWND hwnd, INT cRefreshes, BOOL fRelative)
{
    (void)cRefreshes; (void)fRelative;
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmSetDxFrameDuration(HWND hwnd, INT cRefreshes)
{
    (void)cRefreshes;
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmTransitionOwnedWindow(HWND hwnd, int target)
{
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
    if (target < -1 || target > 1) return DWM_E_INVALIDARG;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmRenderGesture(int gt, UINT cContacts, const DWORD *pdwPointerID, const POINT *pPoints)
{
    (void)gt;
    if (cContacts > 0) {
        size_t id_bytes = 0, pt_bytes = 0;
        if (!pdwPointerID || !pPoints ||
            __builtin_mul_overflow((size_t)cContacts, sizeof(DWORD), &id_bytes) ||
            __builtin_mul_overflow((size_t)cContacts, sizeof(POINT), &pt_bytes) ||
            !tt_mem_readable(pdwPointerID, id_bytes) ||
            !tt_mem_readable(pPoints, pt_bytes))
            return DWM_E_INVALIDARG;
    }
    return DWM_S_OK;
}

struct dwm_tether_entry {
    POINT pt;
    int   state;
};
std::list<DWORD> g_dwm_tethers_lru;
std::unordered_map<DWORD, std::pair<dwm_tether_entry, std::list<DWORD>::iterator>> g_dwm_tethers;
std::list<HWND> g_dwm_swapchains_lru;
std::unordered_map<HWND, std::pair<void *, std::list<HWND>::iterator>> g_dwm_swapchains;
std::list<HWND> g_dwm_surface_updates_lru;
std::unordered_map<HWND, std::pair<uint64_t, std::list<HWND>::iterator>> g_dwm_surface_updates;
DWORD g_dwm_last_flick_action = 0;

namespace {
void dwm_sync_hwnd_live_locked()
{
    uint32_t live = (!thumbs.empty() || !iconics.empty() || !mil_attached.empty() ||
                     !g_dwm_swapchains.empty() || !g_dwm_surface_updates.empty()) ? 1u : 0u;
    __atomic_store_n(&g_dwm_hwnd_live, live, __ATOMIC_RELEASE);
}
} // namespace

extern "C" void tt_dwmapi_ext_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&g_dwm_hwnd_live, __ATOMIC_ACQUIRE)) return;
    tt::ScopedLock l(dwm_lock);
    for (auto it = thumbs.begin(); it != thumbs.end(); )
        it = (it->second.dest == h || it->second.src == h) ? thumbs.erase(it) : std::next(it);
    iconics.erase(h);
    mil_attached.erase(h);
    if (auto it = g_dwm_swapchains.find(h); it != g_dwm_swapchains.end()) {
        g_dwm_swapchains_lru.erase(it->second.second);
        g_dwm_swapchains.erase(it);
    }
    if (auto it = g_dwm_surface_updates.find(h); it != g_dwm_surface_updates.end()) {
        g_dwm_surface_updates_lru.erase(it->second.second);
        g_dwm_surface_updates.erase(it);
    }
    dwm_sync_hwnd_live_locked();
}

bool dwm_is_window(HWND h)
{
    if (!h) return false;
    typedef BOOL (WINAPI *iw_t)(HWND);
    auto fn = (iw_t)tt_builtin_lookup("user32", "IsWindow");
    return fn ? fn(h) != FALSE : true;
}

static void dwm_tether_set_locked(DWORD dwPointerID, BOOL fEnable, POINT ptTether, int state)
{
    auto it = g_dwm_tethers.find(dwPointerID);
    if (fEnable) {
        if (it != g_dwm_tethers.end()) {
            it->second.first = { ptTether, state };
            g_dwm_tethers_lru.splice(g_dwm_tethers_lru.end(), g_dwm_tethers_lru, it->second.second);
            return;
        }
        if (g_dwm_tethers.size() >= 64 && !g_dwm_tethers_lru.empty()) {
            g_dwm_tethers.erase(g_dwm_tethers_lru.front());
            g_dwm_tethers_lru.pop_front();
        }
        g_dwm_tethers_lru.push_back(dwPointerID);
        g_dwm_tethers.emplace(dwPointerID, std::make_pair(dwm_tether_entry{ ptTether, state }, std::prev(g_dwm_tethers_lru.end())));
    } else if (it != g_dwm_tethers.end()) {
        g_dwm_tethers_lru.erase(it->second.second);
        g_dwm_tethers.erase(it);
    }
}

static WINAPI LONG tt_DwmTetherContact(DWORD dwPointerID, BOOL fEnable, POINT ptTether)
{
    if (dwPointerID == 0) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    dwm_tether_set_locked(dwPointerID, fEnable, ptTether, 0);
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmTetherTextContact(DWORD dwPointerID, BOOL fEnable, POINT ptTether, int state)
{
    if (dwPointerID == 0) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    dwm_tether_set_locked(dwPointerID, fEnable, ptTether, state);
    return DWM_S_OK;
}

namespace {
struct DWM_COLORIZATION_PARAMS_ {
    DWORD clrColor;
    DWORD clrAfterGlow;
    DWORD nIntensity;
    DWORD clrAfterGlowBalance;
    DWORD clrBlurBalance;
    DWORD clrGlassReflectionIntensity;
    BOOL  fOpaque;
};
static_assert(sizeof(DWM_COLORIZATION_PARAMS_) == 28);
DWM_COLORIZATION_PARAMS_ g_dwm_color_params = { 0xFF336699u, 0xFF336699u, 50u, 10u, 50u, 50u, TRUE };
} /* anonymous namespace */

static WINAPI LONG tt_DwmpGetColorizationParameters(DWM_COLORIZATION_PARAMS_ *params)
{
    if (!params || !tt_mem_writable(params, sizeof(*params))) return DWM_E_INVALIDARG;
    DWM_COLORIZATION_PARAMS_ snap = tt::locked_copy(dwm_lock, g_dwm_color_params);
    memcpy(params, &snap, sizeof snap);
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmpSetColorizationParameters(const DWM_COLORIZATION_PARAMS_ *params, UINT unknown)
{
    (void)unknown;
    if (!params || !tt_mem_readable(params, sizeof(*params))) return DWM_E_INVALIDARG;
    DWM_COLORIZATION_PARAMS_ in;
    memcpy(&in, params, sizeof in);
    tt::ScopedLock l(dwm_lock);
    g_dwm_color_params = in;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmpDxgiIsThreadDesktopComposited(BOOL *pfIsComposited)
{
    if (!pfIsComposited || !tt_mem_writable(pfIsComposited, sizeof(BOOL))) return DWM_E_INVALIDARG;
    *pfIsComposited = TRUE;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmpEnableDDASupport(void) { return DWM_S_OK; }
struct LUID_dwm_ { DWORD LowPart; LONG HighPart; };
static WINAPI LONG tt_DwmpDxGetWindowSharedSurface(HWND hwnd, LUID_dwm_ adapterLuid, HANDLE hMonitor, DWORD dwFlags, DWORD *pFmt, HANDLE *phSurface, ULONGLONG *pUpdateId)
{
    (void)hwnd; (void)adapterLuid; (void)hMonitor; (void)dwFlags; (void)pFmt;
    if (phSurface && tt_mem_writable(phSurface, sizeof(HANDLE))) *phSurface = nullptr;
    if (pUpdateId && tt_mem_writable(pUpdateId, sizeof(ULONGLONG))) *pUpdateId = 0;
    return (LONG)E_NOTIMPL;
}
static WINAPI LONG tt_DwmpDxUpdateWindowSharedSurface(HWND hwnd, ULONGLONG updateId, DWORD flags, HMONITOR hMonitor, const RECT *pDirtyRect)
{
    (void)flags; (void)hMonitor;
    if (!hwnd || !dwm_is_window(hwnd)) return DWM_E_INVALIDARG;
    if (pDirtyRect && !tt_mem_readable(pDirtyRect, sizeof(RECT))) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    auto it = g_dwm_surface_updates.find(hwnd);
    if (it != g_dwm_surface_updates.end()) {
        it->second.first = updateId;
        g_dwm_surface_updates_lru.splice(g_dwm_surface_updates_lru.end(), g_dwm_surface_updates_lru, it->second.second);
    } else {
        if (g_dwm_surface_updates.size() >= 256 && !g_dwm_surface_updates_lru.empty()) {
            g_dwm_surface_updates.erase(g_dwm_surface_updates_lru.front());
            g_dwm_surface_updates_lru.pop_front();
        }
        g_dwm_surface_updates_lru.push_back(hwnd);
        g_dwm_surface_updates.emplace(hwnd, std::make_pair(updateId, std::prev(g_dwm_surface_updates_lru.end())));
    }
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpDxBindSwapChain(HWND hwnd, void *swapChain, void *pUnk)
{
    (void)pUnk;
    if (!hwnd || !dwm_is_window(hwnd)) return DWM_E_INVALIDARG;
    if (!swapChain || !tt_mem_readable(swapChain, sizeof(void *))) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    auto it = g_dwm_swapchains.find(hwnd);
    if (it != g_dwm_swapchains.end()) {
        it->second.first = swapChain;
        g_dwm_swapchains_lru.splice(g_dwm_swapchains_lru.end(), g_dwm_swapchains_lru, it->second.second);
    } else {
        if (g_dwm_swapchains.size() >= 256 && !g_dwm_swapchains_lru.empty()) {
            g_dwm_swapchains.erase(g_dwm_swapchains_lru.front());
            g_dwm_swapchains_lru.pop_front();
        }
        g_dwm_swapchains_lru.push_back(hwnd);
        g_dwm_swapchains.emplace(hwnd, std::make_pair(swapChain, std::prev(g_dwm_swapchains_lru.end())));
    }
    dwm_sync_hwnd_live_locked();
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpDxUnbindSwapChain(HWND hwnd, void *swapChain)
{
    if (!hwnd) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    auto it = g_dwm_swapchains.find(hwnd);
    if (it != g_dwm_swapchains.end() && (!swapChain || it->second.first == swapChain)) {
        g_dwm_swapchains_lru.erase(it->second.second);
        g_dwm_swapchains.erase(it);
        dwm_sync_hwnd_live_locked();
    }
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpDxUpdateWindowRedirectionBltSurface(HWND hwnd, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void *a9)
{ (void)hwnd; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; return (LONG)E_NOTIMPL; }
static WINAPI LONG tt_DwmpRenderFlick(DWORD dwFlickAction, DWORD dwFlags, DWORD dwPtPacked)
{
    (void)dwPtPacked;
    if (dwFlags & ~0xFFFFu) return DWM_E_INVALIDARG;
    /* FLICK_DATA packs 5-bit command + direction/modifiers/iActionArgument across all 32 bits. */
    tt::ScopedLock l(dwm_lock);
    g_dwm_last_flick_action = dwFlickAction & 0x1Fu;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpAllocateSecurityDescriptor(DWORD a1, void **ppSD)
{
    (void)a1;
    if (!ppSD || !tt_mem_writable(ppSD, sizeof(*ppSD))) {
        ULONG_PTR info[2] = { 1u, (ULONG_PTR)ppSD };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return DWM_E_INVALIDARG;
    }
    *ppSD = nullptr;
    auto initsd = TT_BUILTIN_FN("advapi32", InitializeSecurityDescriptor, BOOL, void *, DWORD);
    if (!initsd) return (LONG)E_OUTOFMEMORY;
    void *sd = tt_LocalAlloc(0x0040u /* LPTR */, 40u);
    if (!sd) return (LONG)E_OUTOFMEMORY;
    if (!initsd(sd, 1u /* SECURITY_DESCRIPTOR_REVISION */)) {
        tt_LocalFree(sd);
        return (LONG)E_FAIL;
    }
    {
        tt::ScopedLock l(dwm_lock);
        g_dwm_sds.insert(sd);
    }
    *ppSD = sd;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpFreeSecurityDescriptor(void *pSD)
{
    if (!pSD || !tt_mem_readable(pSD, sizeof(DWORD))) return DWM_E_INVALIDARG;
    bool owned = false;
    {
        tt::ScopedLock l(dwm_lock);
        owned = g_dwm_sds.erase(pSD) > 0;
    }
    if (owned) tt_LocalFree(pSD);
    return DWM_S_OK;
}

/* Undocumented -noname ordinal Dwmp* exports (mapped in src/ordinals.inc) */
static WINAPI LONG tt_DwmpRestartComposition(void) { return DWM_S_OK; }
static WINAPI LONG tt_DwmpSetColorizationColor(DWORD color, BOOL opaque, ULONG /* unknown */)
{
    tt::ScopedLock l(dwm_lock);
    g_dwm_color_params.clrColor = color;
    g_dwm_color_params.fOpaque = opaque;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpStartOrStopFlip3D(void) { return (LONG)E_NOTIMPL; }
static WINAPI LONG tt_DwmpIsCompositionCapable(BOOL *pfCapable, ULONG /* unknown */)
{
    if (!pfCapable || !tt_mem_writable(pfCapable, sizeof(BOOL))) return DWM_E_INVALIDARG;
    *pfCapable = TRUE;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpGetGlobalState(DWORD *pState)
{
    if (!pState || !tt_mem_writable(pState, sizeof(DWORD))) return DWM_E_INVALIDARG;
    *pState = 1;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpEnableRedirection(BOOL fEnable) { (void)fEnable; return DWM_S_OK; }
static WINAPI LONG tt_DwmpOpenGraphicsStream(void *a1, void *a2) { (void)a1; (void)a2; return (LONG)E_NOTIMPL; }
static WINAPI LONG tt_DwmpCloseGraphicsStream(void *a1) { (void)a1; return DWM_S_OK; }
static WINAPI LONG tt_DwmpSetGraphicsStreamTransformHint(UINT idx, const MilMatrix3x2D_ *m)
{
    (void)idx; (void)m;
    return DWM_E_COMPOSITIONDISABLED;
}
static WINAPI LONG tt_DwmpActivateLivePreview(BOOL a1, HWND a2, HWND a3, DWORD a4, ULONG_PTR /* unknown */) { (void)a1; (void)a2; (void)a3; (void)a4; return DWM_S_OK; }
static WINAPI LONG tt_DwmpQueryThumbnailType(HANDLE h, DWORD *pType)
{
    if (!pType || !tt_mem_writable(pType, sizeof(DWORD))) return DWM_E_INVALIDARG;
    if (!h) return DWM_E_INVALIDARG;
    bool found = false;
    {
        tt::ScopedLock l(dwm_lock);
        found = thumbs.find(h) != thumbs.end();
    }
    if (!found) return DWM_E_INVALIDARG;
    *pType = 2u;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpStartupViaUserInit(void) { return DWM_S_OK; }
static WINAPI LONG tt_DwmpGetAssessment(DWORD *pVal)
{
    (void)pVal;
    return DWM_E_COMPOSITIONDISABLED;
}
static WINAPI LONG tt_DwmpGetAssessmentUsage(DWORD *pVal)
{
    (void)pVal;
    return DWM_E_INVALIDARG;
}
static WINAPI LONG tt_DwmpSetAssessmentUsage(DWORD val)
{
    tt::ScopedLock l(dwm_lock);
    g_dwm_assessment_usage = val;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpIsSessionDWM(BOOL *pfIsDwm)
{
    if (!pfIsDwm || !tt_mem_writable(pfIsDwm, sizeof(BOOL))) return DWM_E_INVALIDARG;
    *pfIsDwm = TRUE;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpRegisterThumbnail(HWND dst, HWND src, HANDLE *out, ULONG_PTR, ULONG_PTR /* unknown */)
{ return tt_DwmRegisterThumbnail(dst, src, out); }
static WINAPI LONG tt_DwmpDxgiDisableRedirection(void) { return DWM_S_OK; }
static WINAPI LONG tt_DwmpDxgiEnableRedirection(void) { return DWM_S_OK; }
static WINAPI LONG tt_DwmpGetCompositionTimingInfoEx(HWND hwnd, void *info)
{
    typedef LONG (WINAPI *fn_t)(HWND, void *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "dwmapi", "DwmGetCompositionTimingInfo");
    return fn ? fn(hwnd, info) : (LONG)E_NOTIMPL;
}
static WINAPI LONG tt_DwmpDxSetContentHostingInformation(HWND hwnd, void *info)
{ (void)hwnd; (void)info; return (LONG)E_NOTIMPL; }

static WINAPI HRESULT tt_DllCanUnloadNow(void)
{
    return S_FALSE;
}

static WINAPI HRESULT tt_DllGetClassObject(const void *rclsid, const void *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, 16) || !tt_mem_readable(riid, 16))
        return E_INVALIDARG;
    return (HRESULT)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

/* Windows SDK dwmapi.h: HRESULT WINAPI DwmGetUnmetTabRequirements(HWND appWindow, DWM_TAB_WINDOW_REQUIREMENTS *value) */
static WINAPI HRESULT tt_DwmGetUnmetTabRequirements(HWND appWindow, DWORD *value)
{
    if (!value || !tt_mem_writable(value, sizeof(DWORD))) return E_POINTER;
    *value = 0; /* DWMTWR_NONE */
    if (!appWindow) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_DwmpUpdateProxyWindowForCapture(HWND hWnd, BOOL fEnable)
{
    (void)fEnable;
    if (!hWnd) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_dwmapi_ord_stub(void) { return E_NOTIMPL; }

TT_EXPORTS("dwmapi", dwmapi_ext,
    TT_X(DwmAttachMilContent),
    TT_X(DwmDetachMilContent),
    TT_X(DwmEnableComposition),
    TT_X(DwmGetGraphicsStreamClient),
    TT_X(DwmGetGraphicsStreamTransformHint),
    TT_X(DwmGetTransportAttributes),
    TT_X(DwmInvalidateIconicBitmaps),
    TT_X(DwmModifyPreviousDxFrameDuration),
    TT_X(DwmQueryThumbnailSourceSize),
    TT_X(DwmRegisterThumbnail),
    TT_X(DwmRenderGesture),
    TT_X(DwmSetDxFrameDuration),
    TT_X(DwmSetIconicLivePreviewBitmap),
    TT_X(DwmSetIconicThumbnail),
    TT_X(DwmShowContact),
    TT_X(DwmTetherContact),
    TT_X(DwmTetherTextContact),
    TT_X(DwmTransitionOwnedWindow),
    TT_X(DwmUnregisterThumbnail),
    TT_X(DwmUpdateThumbnailProperties),
    TT_X(DwmpActivateLivePreview),
    TT_X(DwmpAllocateSecurityDescriptor),
    TT_X(DwmpCloseGraphicsStream),
    TT_X(DwmpDxBindSwapChain),
    TT_X(DwmpDxGetWindowSharedSurface),
    TT_X(DwmpDxSetContentHostingInformation),
    TT_X(DwmpDxUnbindSwapChain),
    TT_X(DwmpDxUpdateWindowRedirectionBltSurface),
    TT_X(DwmpDxUpdateWindowSharedSurface),
    TT_X(DwmpDxgiDisableRedirection),
    TT_X(DwmpDxgiEnableRedirection),
    TT_X(DwmpDxgiIsThreadDesktopComposited),
    TT_X(DwmpEnableDDASupport),
    TT_X(DwmpEnableRedirection),
    TT_X(DwmpFreeSecurityDescriptor),
    TT_X(DwmpGetAssessment),
    TT_X(DwmpGetAssessmentUsage),
    TT_X(DwmpGetColorizationParameters),
    TT_X(DwmpGetCompositionTimingInfoEx),
    TT_X(DwmpGetGlobalState),
    TT_X(DwmpIsCompositionCapable),
    TT_X(DwmpIsSessionDWM),
    TT_X(DwmpOpenGraphicsStream),
    TT_X(DwmpQueryThumbnailType),
    TT_X(DwmpRegisterThumbnail),
    TT_X(DwmpRenderFlick),
    TT_X(DwmpRestartComposition),
    TT_X(DwmpSetAssessmentUsage),
    TT_X(DwmpSetColorizationColor),
    TT_X(DwmpSetColorizationParameters),
    TT_X(DwmpSetGraphicsStreamTransformHint),
    TT_X(DwmpStartOrStopFlip3D),
    TT_X(DwmpStartupViaUserInit),
    TT_X(DllCanUnloadNow),
    TT_X(DllGetClassObject),
    TT_X(DwmGetUnmetTabRequirements),
    TT_X(DwmpUpdateProxyWindowForCapture),
    { "#138", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) }, { "#139", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#140", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) },
    { "#141", (void *)TT_TAKES(tt_dwmapi_ord_stub, 7) }, { "#142", (void *)TT_TAKES(tt_dwmapi_ord_stub, 11) }, { "#144", (void *)TT_TAKES(tt_dwmapi_ord_stub, 5) },
    { "#145", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#147", (void *)TT_TAKES(tt_dwmapi_ord_stub, 7) }, { "#148", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#150", (void *)TT_TAKES(tt_dwmapi_ord_stub, 5) }, { "#151", (void *)TT_TAKES(tt_dwmapi_ord_stub, 5) }, { "#152", (void *)TT_TAKES(tt_dwmapi_ord_stub, 4) },
    { "#153", (void *)TT_TAKES(tt_dwmapi_ord_stub, 6) }, { "#154", (void *)TT_TAKES(tt_dwmapi_ord_stub, 6) }, { "#155", (void *)TT_TAKES(tt_dwmapi_ord_stub, 5) },
    { "#157", (void *)TT_TAKES(tt_dwmapi_ord_stub, 5) }, { "#158", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#159", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) },
    { "#160", (void *)TT_TAKES(tt_dwmapi_ord_stub, 4) }, { "#161", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) }, { "#162", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#163", (void *)TT_TAKES(tt_dwmapi_ord_stub, 4) }, { "#164", (void *)TT_TAKES(tt_dwmapi_ord_stub, 8) }, { "#165", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) },
    { "#166", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) }, { "#167", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) }, { "#168", (void *)tt_dwmapi_ord_stub },
    { "#169", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) }, { "#170", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#171", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#172", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#173", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) }, { "#174", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#175", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) }, { "#176", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#177", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) },
    { "#178", (void *)TT_TAKES(tt_dwmapi_ord_stub, 5) }, { "#179", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#180", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#181", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) }, { "#182", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#184", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#185", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) }, { "#186", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#187", (void *)TT_TAKES(tt_dwmapi_ord_stub, 6) },
    { "#188", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) }, { "#189", (void *)TT_TAKES(tt_dwmapi_ord_stub, 1) }, { "#190", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#191", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) }, { "#192", (void *)TT_TAKES(tt_dwmapi_ord_stub, 4) }, { "#193", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#194", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) }, { "#195", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) }, { "#196", (void *)TT_TAKES(tt_dwmapi_ord_stub, 3) },
    { "#197", (void *)TT_TAKES(tt_dwmapi_ord_stub, 2) })
