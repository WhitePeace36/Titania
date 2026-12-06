/*
 * dwmapi_ext.cpp: additional Desktop Window Manager API exports (thumbnails, iconic bitmaps,
 * MIL content attachment, transport/graphics-stream queries, composition toggle, touch contacts).
 */
#include "titania.h"
#include "user.h"
#include "com.h"
#include <pthread.h>
#include <unordered_map>
#include <unordered_set>

namespace {

constexpr LONG DWM_S_OK = 0;
constexpr LONG DWM_E_INVALIDARG = (LONG)0x80070057;
constexpr LONG DWM_E_HANDLE = (LONG)0x80070006;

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
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
    tt::ScopedLock l(dwm_lock);
    mil_attached.insert(hwnd);
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmDetachMilContent(HWND hwnd)
{
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
    tt::ScopedLock l(dwm_lock);
    mil_attached.erase(hwnd);
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmEnableComposition(UINT uCompositionAction)
{
    /* Windows 8+: DWM composition is always enabled; valid actions 0 (disable) and 1 (enable) succeed */
    if (uCompositionAction > 1u) return DWM_E_INVALIDARG;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmGetGraphicsStreamClient(UINT uIndex, GUID *pClientUuid)
{
    if (!pClientUuid || !tt_mem_writable(pClientUuid, sizeof(GUID))) return DWM_E_INVALIDARG;
    if (uIndex != 0) return DWM_E_INVALIDARG;
    *pClientUuid = local_mil_client_uuid;
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmGetGraphicsStreamTransformHint(UINT uIndex, MilMatrix3x2D_ *pTransform)
{
    if (!pTransform || !tt_mem_writable(pTransform, sizeof(MilMatrix3x2D_))) return DWM_E_INVALIDARG;
    if (uIndex != 0) return DWM_E_INVALIDARG;
    pTransform->S_11 = 1.0; pTransform->S_12 = 0.0;
    pTransform->S_21 = 0.0; pTransform->S_22 = 1.0;
    pTransform->DX = 0.0;   pTransform->DY = 0.0;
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
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
    tt::ScopedLock l(dwm_lock);
    iconics.erase(hwnd);
    return DWM_S_OK;
}

static WINAPI LONG tt_DwmRegisterThumbnail(HWND hwndDest, HWND hwndSrc, HANDLE *phThumbnailId)
{
    if (!phThumbnailId || !tt_mem_writable(phThumbnailId, sizeof(HANDLE))) return DWM_E_INVALIDARG;
    *phThumbnailId = nullptr;
    if (!hwndDest || !hwndSrc || hwndDest == hwndSrc) return DWM_E_INVALIDARG;
    tt_window *wd = tt_window_get(hwndDest);
    tt_window *ws = tt_window_get(hwndSrc);
    if (!wd || !ws) return DWM_E_HANDLE;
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
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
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
    if (!tt_window_get(hwnd)) return DWM_E_HANDLE;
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

TT_EXPORTS("dwmapi", dwmapi_ext,
    TT_X(DwmAttachMilContent),
    TT_X(DwmDetachMilContent),
    TT_X(DwmEnableComposition),
    TT_X(DwmGetGraphicsStreamClient),
    TT_X(DwmGetGraphicsStreamTransformHint),
    TT_X(DwmGetTransportAttributes),
    TT_X(DwmInvalidateIconicBitmaps),
    TT_X(DwmRegisterThumbnail),
    TT_X(DwmSetIconicLivePreviewBitmap),
    TT_X(DwmSetIconicThumbnail),
    TT_X(DwmShowContact),
    TT_X(DwmUnregisterThumbnail),
    TT_X(DwmUpdateThumbnailProperties))
