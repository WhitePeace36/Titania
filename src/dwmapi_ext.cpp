/*
 * dwmapi_ext.cpp: additional Desktop Window Manager API exports (thumbnails, iconic bitmaps,
 * MIL content attachment, transport/graphics-stream queries, composition toggle, touch contacts).
 */
#include "titania.h"
#include "user.h"
#include "xwindow.h"
#include "com.h"
#include <pthread.h>
#include <unordered_map>
#include <unordered_set>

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
std::unordered_map<DWORD, DWORD> contact_modes;
std::unordered_set<void *> g_dwm_sds;
MilMatrix3x2D_ g_dwm_stream0_transform = { 1.0, 0.0, 0.0, 1.0, 0.0, 0.0 };
DWORD g_dwm_assessment_usage = 0;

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
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmDetachMilContent(HWND hwnd)
{
    if (!tt_window_get(hwnd)) return DWM_E_COMPOSITIONDISABLED;
    tt::ScopedLock l(dwm_lock);
    mil_attached.erase(hwnd);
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
    if (!pTransform || !tt_mem_writable(pTransform, sizeof(MilMatrix3x2D_))) return DWM_E_COMPOSITIONDISABLED;
    if (uIndex != 0) return DWM_E_COMPOSITIONDISABLED;
    MilMatrix3x2D_ copy;
    {
        tt::ScopedLock l(dwm_lock);
        copy = g_dwm_stream0_transform;
    }
    *pTransform = copy;
    return DWM_S_OK;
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
    tt::ScopedLock l(dwm_lock);
    HANDLE id = (HANDLE)(next_thumb_id++);
    thumb_entry te = {};
    te.dest = hwndDest;
    te.src = hwndSrc;
    te.props.opacity = 255;
    te.props.fVisible = TRUE;
    thumbs[id] = te;
    *phThumbnailId = id;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmUnregisterThumbnail(HANDLE hThumbnailId)
{
    if (!hThumbnailId) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    auto it = thumbs.find(hThumbnailId);
    if (it == thumbs.end()) return DWM_E_INVALIDARG;
    thumbs.erase(it);
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmUpdateThumbnailProperties(HANDLE hThumbnailId, const DWM_THUMBNAIL_PROPERTIES_ *ptnProperties)
{
    if (!hThumbnailId || !ptnProperties || !tt_mem_readable(ptnProperties, sizeof(DWM_THUMBNAIL_PROPERTIES_)))
        return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    auto it = thumbs.find(hThumbnailId);
    if (it == thumbs.end()) return DWM_E_INVALIDARG;
    DWM_THUMBNAIL_PROPERTIES_ &dst = it->second.props;
    DWORD f = ptnProperties->dwFlags;
    dst.dwFlags |= f;
    if (f & 0x01u /* DWM_TNP_RECTDESTINATION */) dst.rcDestination = ptnProperties->rcDestination;
    if (f & 0x02u /* DWM_TNP_RECTSOURCE */) dst.rcSource = ptnProperties->rcSource;
    if (f & 0x04u /* DWM_TNP_OPACITY */) dst.opacity = ptnProperties->opacity;
    if (f & 0x08u /* DWM_TNP_VISIBLE */) dst.fVisible = ptnProperties->fVisible;
    if (f & 0x10u /* DWM_TNP_SOURCECLIENTAREAONLY */) dst.fSourceClientAreaOnly = ptnProperties->fSourceClientAreaOnly;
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
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmShowContact(DWORD dwPointerID, DWORD eShowContact)
{
    tt::ScopedLock l(dwm_lock);
    contact_modes[dwPointerID] = eShowContact;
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
std::unordered_map<DWORD, dwm_tether_entry> g_dwm_tethers;
std::unordered_map<HWND, void *> g_dwm_swapchains;
std::unordered_map<HWND, uint64_t> g_dwm_surface_updates;
DWORD g_dwm_last_flick_action = 0;

bool dwm_is_window(HWND h)
{
    if (!h) return false;
    typedef BOOL (WINAPI *iw_t)(HWND);
    auto fn = (iw_t)tt_builtin_lookup("user32", "IsWindow");
    return fn ? fn(h) != FALSE : true;
}

static WINAPI LONG tt_DwmTetherContact(DWORD dwPointerID, BOOL fEnable, POINT ptTether)
{
    if (dwPointerID == 0) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    if (fEnable) {
        if (g_dwm_tethers.size() >= 64 && !g_dwm_tethers.count(dwPointerID))
            g_dwm_tethers.erase(g_dwm_tethers.begin());
        g_dwm_tethers[dwPointerID] = { ptTether, 0 };
    } else {
        g_dwm_tethers.erase(dwPointerID);
    }
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmTetherTextContact(DWORD dwPointerID, BOOL fEnable, POINT ptTether, int state)
{
    if (dwPointerID == 0) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    if (fEnable) {
        if (g_dwm_tethers.size() >= 64 && !g_dwm_tethers.count(dwPointerID))
            g_dwm_tethers.erase(g_dwm_tethers.begin());
        g_dwm_tethers[dwPointerID] = { ptTether, state };
    } else {
        g_dwm_tethers.erase(dwPointerID);
    }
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
    tt::ScopedLock l(dwm_lock);
    *params = g_dwm_color_params;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmpSetColorizationParameters(const DWM_COLORIZATION_PARAMS_ *params, UINT unknown)
{
    (void)unknown;
    if (!params || !tt_mem_readable(params, sizeof(*params))) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    g_dwm_color_params = *params;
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
    if (g_dwm_surface_updates.size() >= 256 && !g_dwm_surface_updates.count(hwnd))
        g_dwm_surface_updates.erase(g_dwm_surface_updates.begin());
    g_dwm_surface_updates[hwnd] = updateId;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpDxBindSwapChain(HWND hwnd, void *swapChain, void *pUnk)
{
    (void)pUnk;
    if (!hwnd || !dwm_is_window(hwnd)) return DWM_E_INVALIDARG;
    if (!swapChain || !tt_mem_readable(swapChain, sizeof(void *))) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    if (g_dwm_swapchains.size() >= 256 && !g_dwm_swapchains.count(hwnd))
        g_dwm_swapchains.erase(g_dwm_swapchains.begin());
    g_dwm_swapchains[hwnd] = swapChain;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpDxUnbindSwapChain(HWND hwnd, void *swapChain)
{
    if (!hwnd) return DWM_E_INVALIDARG;
    tt::ScopedLock l(dwm_lock);
    auto it = g_dwm_swapchains.find(hwnd);
    if (it != g_dwm_swapchains.end() && (!swapChain || it->second == swapChain))
        g_dwm_swapchains.erase(it);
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
    if (!ppSD || !tt_mem_writable(ppSD, sizeof(*ppSD))) return DWM_E_INVALIDARG;
    *ppSD = nullptr;
    auto lalloc = TT_BUILTIN_FN("kernel32", LocalAlloc, void *, UINT, SIZE_T);
    auto lfree = TT_BUILTIN_FN("kernel32", LocalFree, HANDLE, HANDLE);
    auto initsd = TT_BUILTIN_FN("advapi32", InitializeSecurityDescriptor, BOOL, void *, DWORD);
    if (!lalloc || !lfree || !initsd) return (LONG)E_OUTOFMEMORY;
    void *sd = lalloc(0x0040u /* LPTR */, 40u);
    if (!sd) return (LONG)E_OUTOFMEMORY;
    if (!initsd(sd, 1u /* SECURITY_DESCRIPTOR_REVISION */)) {
        lfree(sd);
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
    if (owned) {
        auto lfree = TT_BUILTIN_FN("kernel32", LocalFree, HANDLE, HANDLE);
        if (lfree) lfree(pSD);
    }
    return DWM_S_OK;
}

/* Undocumented -noname ordinal Dwmp* exports (mapped in src/ordinals.inc) */
static WINAPI LONG tt_DwmpRestartComposition(void) { return DWM_S_OK; }
static WINAPI LONG tt_DwmpSetColorizationColor(DWORD color, BOOL opaque)
{
    tt::ScopedLock l(dwm_lock);
    g_dwm_color_params.clrColor = color;
    g_dwm_color_params.fOpaque = opaque;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpStartOrStopFlip3D(void) { return (LONG)E_NOTIMPL; }
static WINAPI LONG tt_DwmpIsCompositionCapable(BOOL *pfCapable)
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
    if (idx != 0) return DWM_E_COMPOSITIONDISABLED;
    if (!m || !tt_mem_readable(m, sizeof(*m))) return DWM_E_INVALIDARG;
    MilMatrix3x2D_ copy;
    memcpy(&copy, m, sizeof(copy));
    tt::ScopedLock l(dwm_lock);
    g_dwm_stream0_transform = copy;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpActivateLivePreview(BOOL a1, HWND a2, HWND a3, DWORD a4) { (void)a1; (void)a2; (void)a3; (void)a4; return DWM_S_OK; }
static WINAPI LONG tt_DwmpQueryThumbnailType(HANDLE h, DWORD *pType)
{
    if (!pType || !tt_mem_writable(pType, sizeof(DWORD))) return DWM_E_INVALIDARG;
    *pType = 0;
    if (!h) return DWM_E_HANDLE;
    bool found = false;
    {
        tt::ScopedLock l(dwm_lock);
        found = thumbs.find(h) != thumbs.end();
    }
    if (!found) return DWM_E_HANDLE;
    *pType = 1u;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpStartupViaUserInit(void) { return DWM_S_OK; }
static WINAPI LONG tt_DwmpGetAssessment(DWORD *pVal)
{
    if (!pVal || !tt_mem_writable(pVal, sizeof(DWORD))) return DWM_E_INVALIDARG;
    *pVal = 59u;
    return DWM_S_OK;
}
static WINAPI LONG tt_DwmpGetAssessmentUsage(DWORD *pVal)
{
    if (!pVal || !tt_mem_writable(pVal, sizeof(DWORD))) return DWM_E_INVALIDARG;
    DWORD v = 0;
    {
        tt::ScopedLock l(dwm_lock);
        v = g_dwm_assessment_usage;
    }
    *pVal = v;
    return DWM_S_OK;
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
static WINAPI LONG tt_DwmpRegisterThumbnail(HWND dst, HWND src, HANDLE *out)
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
    { "#138", (void *)tt_dwmapi_ord_stub }, { "#139", (void *)tt_dwmapi_ord_stub }, { "#140", (void *)tt_dwmapi_ord_stub },
    { "#141", (void *)tt_dwmapi_ord_stub }, { "#142", (void *)tt_dwmapi_ord_stub }, { "#144", (void *)tt_dwmapi_ord_stub },
    { "#145", (void *)tt_dwmapi_ord_stub }, { "#147", (void *)tt_dwmapi_ord_stub }, { "#148", (void *)tt_dwmapi_ord_stub },
    { "#150", (void *)tt_dwmapi_ord_stub }, { "#151", (void *)tt_dwmapi_ord_stub }, { "#152", (void *)tt_dwmapi_ord_stub },
    { "#153", (void *)tt_dwmapi_ord_stub }, { "#154", (void *)tt_dwmapi_ord_stub }, { "#155", (void *)tt_dwmapi_ord_stub },
    { "#157", (void *)tt_dwmapi_ord_stub }, { "#158", (void *)tt_dwmapi_ord_stub }, { "#159", (void *)tt_dwmapi_ord_stub },
    { "#160", (void *)tt_dwmapi_ord_stub }, { "#161", (void *)tt_dwmapi_ord_stub }, { "#162", (void *)tt_dwmapi_ord_stub },
    { "#163", (void *)tt_dwmapi_ord_stub }, { "#164", (void *)tt_dwmapi_ord_stub }, { "#165", (void *)tt_dwmapi_ord_stub },
    { "#166", (void *)tt_dwmapi_ord_stub }, { "#167", (void *)tt_dwmapi_ord_stub }, { "#168", (void *)tt_dwmapi_ord_stub },
    { "#169", (void *)tt_dwmapi_ord_stub }, { "#170", (void *)tt_dwmapi_ord_stub }, { "#171", (void *)tt_dwmapi_ord_stub },
    { "#172", (void *)tt_dwmapi_ord_stub }, { "#173", (void *)tt_dwmapi_ord_stub }, { "#174", (void *)tt_dwmapi_ord_stub },
    { "#175", (void *)tt_dwmapi_ord_stub }, { "#176", (void *)tt_dwmapi_ord_stub }, { "#177", (void *)tt_dwmapi_ord_stub },
    { "#178", (void *)tt_dwmapi_ord_stub }, { "#179", (void *)tt_dwmapi_ord_stub }, { "#180", (void *)tt_dwmapi_ord_stub },
    { "#181", (void *)tt_dwmapi_ord_stub }, { "#182", (void *)tt_dwmapi_ord_stub }, { "#184", (void *)tt_dwmapi_ord_stub },
    { "#185", (void *)tt_dwmapi_ord_stub }, { "#186", (void *)tt_dwmapi_ord_stub }, { "#187", (void *)tt_dwmapi_ord_stub },
    { "#188", (void *)tt_dwmapi_ord_stub }, { "#189", (void *)tt_dwmapi_ord_stub }, { "#190", (void *)tt_dwmapi_ord_stub },
    { "#191", (void *)tt_dwmapi_ord_stub }, { "#192", (void *)tt_dwmapi_ord_stub }, { "#193", (void *)tt_dwmapi_ord_stub },
    { "#194", (void *)tt_dwmapi_ord_stub }, { "#195", (void *)tt_dwmapi_ord_stub }, { "#196", (void *)tt_dwmapi_ord_stub },
    { "#197", (void *)tt_dwmapi_ord_stub })
