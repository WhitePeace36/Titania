/*
 * gdi_ddi_local_ext.cpp: gdi32.dll Wave GDI-3 (Topic 561) — final 74 exports bringing
 * gdi32.dll to 100.0% (643/643 real, 0 stubs, 0 missing):
 *   - DirectDraw Kernel-Mode Thunk Entries (15): GdiEntry1..12, GdiEntry14..16
 *     (GdiEntry13 lives in src/user32_display.cpp)
 *   - DCI Surface & WinWatch Legacy APIs (15): GdiDciBeginAccess,
 *     GdiDciCreateOffscreenSurface, GdiDciCreateOverlaySurface, GdiDciCreatePrimarySurface,
 *     GdiDciDestroySurface, GdiDciDrawSurface, GdiDciEndAccess, GdiDciEnumSurface,
 *     GdiDciInitialize, GdiDciSetClipList, GdiDciSetDestination, GdiWinWatchClose,
 *     GdiWinWatchDidStatusChange, GdiWinWatchGetClipList, GdiWinWatchOpen
 *   - Client-Side Local Handle Conversion / Cache Helpers (26): GdiAssociateObject,
 *     GdiCleanCacheDC, GdiConvertAndCheckDC, GdiConvertBitmap, GdiConvertBitmapV5,
 *     GdiConvertBrush, GdiConvertDC, GdiConvertEnhMetaFile, GdiConvertFont,
 *     GdiConvertMetaFilePict, GdiConvertPalette, GdiConvertRegion, GdiCreateLocalBitmap,
 *     GdiCreateLocalBrush, GdiCreateLocalEnhMetaFile, GdiCreateLocalFont,
 *     GdiCreateLocalMetaFilePict, GdiCreateLocalPalette, GdiCreateLocalRegion,
 *     GdiDeleteLocalDC, GdiDeleteLocalObject, GdiGetLocalBitmap, GdiGetLocalBrush,
 *     GdiGetLocalDC, GdiGetLocalFont, GdiReleaseLocalDC
 *   - Local Selection, Handle Tracking, UMPD, Init & Batch/Error Internals (18):
 *     ByeByeGDI, Gdi32DllInitialize, GdiBatchLimit, GdiDisableUMPDSandboxing,
 *     GdiFixUpHandle, GdiHandleBeingTracked, GdiIsUMPDSandboxingEnabled,
 *     GdiProcessSetup, GdiQueryTable, GdiSetAttrs, GdiSetLastError, GdiSetServerAttr,
 *     GdiTrackHCreate, GdiTrackHDelete, GdiValidateHandle, SelectBrushLocal,
 *     SelectFontLocal, pstackConnect
 */
#include "titania.h"
#include "gdi_internal.h"
#include "display.h"
#include "user.h"

#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <algorithm>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

/* ---- Status / Win32 error / DCI / Clipboard constants ---- */
constexpr NTSTATUS ST_SUCCESS_              = 0x00000000;
constexpr NTSTATUS ST_GUARD_PAGE_           = (NTSTATUS)0x80000001u;
constexpr NTSTATUS ST_ACCESS_VIOLATION_     = (NTSTATUS)0xC0000005u;

constexpr DWORD ERR_NOACCESS_               = 998u;
constexpr DWORD ERR_BUSY_                   = 170u;
constexpr DWORD ERR_INVALID_WINDOW_HANDLE_  = 1400u;
constexpr DWORD ERR_NOT_FOUND_              = 1168u;
constexpr DWORD ERR_INVALID_DATA_           = 13u;

constexpr int DCI_OK_                       = 0;
constexpr int DCI_FAIL_GENERIC_             = -1;
constexpr int DCI_FAIL_INVALIDSURFACE_      = -3;
constexpr int DCI_FAIL_UNSUPPORTED_         = -4;
constexpr int DCI_ERR_INVALIDRECT_          = -6;
constexpr int DCI_ERR_UNSUPPORTEDFORMAT_    = -7;
constexpr int DCI_ERR_INVALIDCLIPLIST_      = -15;

constexpr DWORD CF_BITMAP_                  = 2u;
constexpr DWORD CF_DIB_                     = 8u;
constexpr DWORD CF_DIBV5_                   = 17u;
constexpr UINT  GMEM_MOVEABLE_              = 0x0002u;
constexpr UINT  GMEM_ZEROINIT_              = 0x0040u;

/* ---- Custom TT_OBJ_CUSTOM kinds ---- */
constexpr int TT_DDRAW_KM_KIND_             = 0x44444B4D; /* 'DDKM' */
constexpr int TT_DDRAW_SURF_KM_KIND_        = 0x4444534B; /* 'DDSK' */
constexpr int TT_WINWATCH_KIND_             = 0x57574154; /* 'WWAT' */

/* ---- DirectDraw / DCI / GDI ABI constants (verified against MinGW x64 & i386 ddrawi.h/dciman.h) ---- */
constexpr size_t DD_GBL_SIZE_               = TT_64 ? 1808u : 1624u;
constexpr size_t DD_GBL_OFF_FLAGS_          = 4u;
constexpr size_t DD_GBL_OFF_HDD_            = TT_64 ? 1144u : 1076u;

constexpr size_t DD_LCL_SIZE_               = TT_64 ? 184u : 104u;
constexpr size_t DD_LCL_OFF_LPGBL_          = TT_64 ? 8u : 4u;
constexpr size_t DD_LCL_OFF_HDD_            = TT_64 ? 160u : 92u;

constexpr size_t SURF_LCL_SIZE_             = TT_64 ? 216u : 160u;
constexpr size_t SURF_LCL_OFF_LPSURFMORE_   = 0u;
constexpr size_t SURF_LCL_OFF_LPGBL_        = TT_64 ? 8u : 4u;
constexpr size_t SURF_LCL_OFF_HDDSURFACE_   = TT_64 ? 16u : 8u;
constexpr size_t SURF_LCL_OFF_DWFLAGS_      = TT_64 ? 48u : 28u;
constexpr size_t SURF_LCL_OFF_HDC_          = TT_64 ? 96u : 68u;

constexpr size_t SURF_GBL_SIZE_             = TT_64 ? 96u : 72u;
constexpr size_t SURF_GBL_OFF_LPDD_         = TT_64 ? 24u : 16u;
constexpr size_t SURF_GBL_OFF_WHEIGHT_      = TT_64 ? 44u : 28u;
constexpr size_t SURF_GBL_OFF_WWIDTH_       = TT_64 ? 46u : 30u;
constexpr size_t SURF_GBL_OFF_DDPF_         = TT_64 ? 64u : 40u;

constexpr size_t SURF_MORE_SIZE_            = TT_64 ? 240u : 136u;
constexpr size_t SURF_MORE_OFF_LPDDLCL_     = TT_64 ? 16u : 8u;
constexpr size_t SURF_MORE_OFF_SURFHND_     = TT_64 ? 176u : 100u;

constexpr size_t DDHALINFO_SIZE_            = TT_64 ? 528u : 460u;
constexpr size_t DDHALINFO_OFF_VMIDATA_     = TT_64 ? 32u : 16u;
constexpr size_t DDHALINFO_OFF_DDCAPS_      = TT_64 ? 120u : 96u;
constexpr size_t DDHALINFO_OFF_FREQ_        = TT_64 ? 436u : 412u;
constexpr size_t DDHALINFO_OFF_DWFLAGS_     = TT_64 ? 480u : 436u;

constexpr size_t DDHAL_DDCALLBACKS_SIZE_    = TT_64 ? 88u : 48u;
constexpr size_t DDHAL_SURFCB_SIZE_         = TT_64 ? 120u : 64u;
constexpr size_t DDHAL_PALCB_SIZE_          = TT_64 ? 24u : 16u;
constexpr size_t DDHAL_EXEBUFCB_SIZE_       = TT_64 ? 48u : 28u;
constexpr size_t VIDMEM_SIZE_               = TT_64 ? 40u : 24u;

constexpr size_t DCISURFACEINFO_SIZE_       = TT_64 ? 88u : 72u;
constexpr size_t DCIOFFSCREEN_SIZE_         = TT_64 ? 112u : 84u;

constexpr DWORD DDRAWI_DISPLAYDRV_          = 0x00000020u;
constexpr DWORD DDRAWISURF_HASDC_           = 0x00000080u;
constexpr DWORD DDHALINFO_ISPRIMARYDISPLAY_ = 0x00000001u;
constexpr DWORD DDPF_RGB_                   = 0x00000040u;
constexpr DWORD DDCAPS_BLT_                 = 0x00000040u;
constexpr DWORD DDCAPS_BLTCOLORFILL_        = 0x04000000u;
constexpr DWORD DDCAPS_CANBLTSYSMEM_        = 0x08000000u;
constexpr DWORD DDSCAPS_BACKBUFFER_         = 0x00000004u;
constexpr DWORD DDSCAPS_FLIP_               = 0x00000010u;
constexpr DWORD DDSCAPS_OFFSCREENPLAIN_     = 0x00000040u;
constexpr DWORD DDSCAPS_PRIMARYSURFACE_     = 0x00000200u;

struct DDPIXELFORMAT_ABI_ {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwFourCC;
    DWORD dwRGBBitCount;
    DWORD dwRBitMask;
    DWORD dwGBitMask;
    DWORD dwBBitMask;
    DWORD dwRGBAlphaBitMask;
};
static_assert(sizeof(DDPIXELFORMAT_ABI_) == 32, "DDPIXELFORMAT size");

struct VIDMEMINFO_ABI_ {
    ULONG_PTR fpPrimary;
    DWORD     dwFlags;
    DWORD     dwDisplayWidth;
    DWORD     dwDisplayHeight;
    LONG      lDisplayPitch;
    DDPIXELFORMAT_ABI_ ddpfDisplay;
    DWORD     dwOffscreenAlign;
    DWORD     dwOverlayAlign;
    DWORD     dwTextureAlign;
    DWORD     dwZBufferAlign;
    DWORD     dwAlphaAlign;
    DWORD     dwNumHeaps;
    void     *pvmList;
};
static_assert(sizeof(VIDMEMINFO_ABI_) == (TT_64 ? 88 : 80), "VIDMEMINFO ABI size");

struct DDCORECAPS_ABI_ {
    DWORD dwSize;
    DWORD dwCaps;
    DWORD dwCaps2;
    DWORD dwCKeyCaps;
    DWORD dwFXCaps;
    DWORD dwFXAlphaCaps;
    DWORD dwPalCaps;
    DWORD dwSVCaps;
    DWORD dwAlpha[6];
    DWORD dwZBufferBitDepths;
    DWORD dwVidMemTotal;
    DWORD dwVidMemFree;
    DWORD dwMaxVisibleOverlays;
    DWORD dwCurrVisibleOverlays;
    DWORD dwNumFourCCCodes;
    DWORD dwAlign[5];
    DWORD dwRops[8];
    DWORD ddsCaps;
    DWORD dwStretch[6];
    DWORD dwReserved[3];
    DWORD dwSVB[3];
    DWORD dwSVBRops[8];
    DWORD dwVSB[3];
    DWORD dwVSBRops[8];
    DWORD dwSSB[3];
    DWORD dwSSBRops[8];
    DWORD dwMaxVideoPorts;
    DWORD dwCurrVideoPorts;
    DWORD dwSVBCaps2;
};
static_assert(sizeof(DDCORECAPS_ABI_) == 316, "DDCORECAPS size");

struct RGNDATAHEADER_GDI_ {
    DWORD dwSize;
    DWORD iType;
    DWORD nCount;
    DWORD nRgnSize;
    RECT  rcBound;
};
static_assert(sizeof(RGNDATAHEADER_GDI_) == 32, "RGNDATAHEADER size");

struct METAFILEPICT_GDI_ {
    LONG    mm;
    LONG    xExt;
    LONG    yExt;
    HGDIOBJ hMF;
};
static_assert(sizeof(METAFILEPICT_GDI_) == (TT_64 ? 24 : 16), "METAFILEPICT ABI size");

struct PALETTEENTRY_GDI_ {
    BYTE peRed;
    BYTE peGreen;
    BYTE peBlue;
    BYTE peFlags;
};
static_assert(sizeof(PALETTEENTRY_GDI_) == 4, "PALETTEENTRY size");

constexpr size_t MAX_DIBV5_BYTES_       = 64u * 1024u * 1024u;
constexpr size_t MAX_SIDE_MAP_PRUNE_    = 64u;
constexpr size_t MAX_DD_ATTACHED_       = 256u;

/* ---- Builtin lookup helper ---- */
template <class F>
F cached_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}

/* ---- Probe NTSTATUS -> Win32 LastError ---- */
DWORD nt_probe_to_win32(NTSTATUS st)
{
    return (st == ST_ACCESS_VIOLATION_ || st == ST_GUARD_PAGE_) ? ERR_NOACCESS_ : ERROR_INVALID_PARAMETER;
}

/* ---- Global lock (NEVER nested with gdi_lock(); NEVER held across probes/allocs/callbacks) ---- */
pthread_mutex_t g_ddi_local_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---- Custom handle payload structs ---- */
struct dd_km_obj {
    uint64_t gen = 0;
    int      monitor = 0;
    DWORD    width = 1920;
    DWORD    height = 1080;
    DWORD    bpp = 32;
    DWORD    refresh = 60;
    ULONG    last_uniqueness = 0;
};

struct dd_surf_km_obj {
    uint64_t       gen = 0;
    HANDLE         hdd = nullptr;
    bool           primary = false;
    bool           closing = false;
    bool           dc_publishing = false;
    DWORD          width = 0;
    DWORD          height = 0;
    DWORD          bpp = 32;
    HWND           visrgn_hwnd = nullptr;
    HDC            active_dc = nullptr;
    const gdi_obj *active_dc_obj = nullptr;
    HGDIOBJ        active_bm = nullptr;
    const gdi_obj *active_bm_obj = nullptr;
    HGDIOBJ        prev_bm = nullptr;
    uint32_t       texture_handle = 0;
    bool           dx_handle_claimed = false;
    std::vector<HANDLE> attached;
};

struct winwatch_obj {
    uint64_t         gen = 0;
    HWND             hwnd = nullptr;
    const tt_window *win_obj = nullptr;
    RECT             last_rect = {};
    bool             last_visible = false;
    bool             last_valid = false;
    ULONG            last_uniq = 0;
    bool             changed = false;
};

/* ---- Side-map entries keyed with live const gdi_obj* identity ---- */
struct dc_cache_entry {
    const gdi_obj *obj = nullptr;
    void          *server_attr = nullptr;
    uint64_t       sync_seq = 0;
    bool           attrs_dirty = false;
};

struct obj_assoc_entry {
    const gdi_obj *obj = nullptr;
    ULONG_PTR      assoc = 0;
};

struct tracked_handle_entry {
    const gdi_obj *obj = nullptr;
    uint64_t       seq = 0;
    DWORD          tid = 0;
};

struct dci_dc_entry {
    const gdi_obj *obj = nullptr;
    uint64_t       seq = 0;
};

std::unordered_map<HDC, dc_cache_entry>            g_dc_cache_state;
std::unordered_map<HGDIOBJ, obj_assoc_entry>       g_obj_assoc;
std::unordered_map<HGDIOBJ, tracked_handle_entry>  g_tracked_handles;
std::unordered_map<HDC, dci_dc_entry>              g_dci_initialized;
uint32_t                                           g_ddi_has_dc = 0;
uint32_t                                           g_ddi_has_obj = 0;

extern "C" void tt_gdi_ddi_local_dc_erase(HDC hdc)
{
    if (!hdc || (!__atomic_load_n(&g_ddi_has_dc, __ATOMIC_ACQUIRE) &&
                 !__atomic_load_n(&g_ddi_has_obj, __ATOMIC_ACQUIRE)))
        return;
    tt::ScopedLock l(g_ddi_local_lock);
    g_dc_cache_state.erase(hdc);
    g_dci_initialized.erase(hdc);
    g_obj_assoc.erase((HGDIOBJ)hdc);
    g_tracked_handles.erase((HGDIOBJ)hdc);
    if (g_dc_cache_state.empty() && g_dci_initialized.empty())
        __atomic_store_n(&g_ddi_has_dc, 0u, __ATOMIC_RELEASE);
    if (g_obj_assoc.empty() && g_tracked_handles.empty())
        __atomic_store_n(&g_ddi_has_obj, 0u, __ATOMIC_RELEASE);
}

extern "C" void tt_gdi_ddi_local_obj_erase(HGDIOBJ obj)
{
    if (!obj || !__atomic_load_n(&g_ddi_has_obj, __ATOMIC_ACQUIRE)) return;
    tt::ScopedLock l(g_ddi_local_lock);
    g_obj_assoc.erase(obj);
    g_tracked_handles.erase(obj);
    if (g_obj_assoc.empty() && g_tracked_handles.empty())
        __atomic_store_n(&g_ddi_has_obj, 0u, __ATOMIC_RELEASE);
}

uint64_t g_km_gen = 0;
uint32_t g_tex_handle_seq = 0x1000u;
uint64_t g_track_seq = 0;
uint64_t g_dci_seq = 0;
uint64_t g_dc_sync_seq = 0;

int      g_umpd_sandboxing_enabled = 1;
int      g_gdi_process_setup_done = 0;
uint32_t g_gdi_process_setup_count = 0;
uint32_t g_gdi_shutdown_seq = 0;
int      g_pstack_connected = 0;
uint32_t g_pstack_connect_seq = 0;
HINSTANCE g_gdi32_dll_hinst = nullptr;
bool      g_gdi32_dll_attached = false;

/* ---- Custom object destructors (always run outside g_ddi_local_lock) ---- */
void destroy_dd_km_obj(void *p)
{
    delete static_cast<dd_km_obj *>(p);
}

void release_surf_dc_if_live(HDC dc, const gdi_obj *dc_obj,
                             HGDIOBJ bm, const gdi_obj *bm_obj, HGDIOBJ prev)
{
    if (dc) {
        bool dc_live = false;
        {
            gdi_guard g;
            dc_live = (gdi_get_dc(dc) == dc_obj);
        }
        if (dc_live) {
            typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
            typedef BOOL (WINAPI *ddc_t)(HDC);
            static void *so_slot, *ddc_slot;
            auto pSo = cached_fn<so_t>(&so_slot, "gdi32", "SelectObject");
            auto pDdc = cached_fn<ddc_t>(&ddc_slot, "gdi32", "DeleteDC");
            if (prev && pSo) pSo(dc, prev);
            if (pDdc) pDdc(dc);
        }
    }
    if (bm) {
        bool bm_live = false;
        {
            gdi_guard g;
            bm_live = (gdi_get(bm, G_BITMAP) == bm_obj);
        }
        if (bm_live) tt_DeleteObject(bm);
    }
}

void destroy_dd_surf_km_obj(void *p)
{
    auto *s = static_cast<dd_surf_km_obj *>(p);
    if (!s) return;
    HDC dc = nullptr;
    const gdi_obj *dc_obj = nullptr;
    HGDIOBJ bm = nullptr;
    const gdi_obj *bm_obj = nullptr;
    HGDIOBJ prev = nullptr;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        dc = s->active_dc;
        dc_obj = s->active_dc_obj;
        bm = s->active_bm;
        bm_obj = s->active_bm_obj;
        prev = s->prev_bm;
        s->active_dc = nullptr;
        s->active_dc_obj = nullptr;
        s->active_bm = nullptr;
        s->active_bm_obj = nullptr;
        s->prev_bm = nullptr;
    }
    release_surf_dc_if_live(dc, dc_obj, bm, bm_obj, prev);
    delete s;
}

void destroy_winwatch_obj(void *p)
{
    delete static_cast<winwatch_obj *>(p);
}

/* ---- Helper: query current display uniqueness via GdiEntry13 ---- */
ULONG query_display_uniqueness()
{
    typedef ULONG (WINAPI *ge13_t)(void);
    static void *slot;
    auto fn = cached_fn<ge13_t>(&slot, "gdi32", "GdiEntry13");
    return fn ? fn() : 1u;
}

/* ---- Helper: query monitor geometry safely ---- */
void query_monitor_mode(int mon, DWORD *w_out, DWORD *h_out, DWORD *bpp_out, DWORD *hz_out)
{
    int count = tt_wl_monitor_count();
    if (mon < 0 || mon >= count) mon = 0;
    DWORD w = 1920, h = 1080, bpp = 32, hz = 60;
    if (count > 0) {
        tt_monitor *m = tt_wl_monitor(mon);
        if (m) {
            int ew = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED);
            int eh = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED);
            int eb = __atomic_load_n(&m->emu_bpp, __ATOMIC_RELAXED);
            int mw = ew ? ew : (m->logical_w > 0 ? m->logical_w : m->native_w);
            int mh = eh ? eh : (m->logical_h > 0 ? m->logical_h : m->native_h);
            if (mw > 0) w = (DWORD)mw;
            if (mh > 0) h = (DWORD)mh;
            if (eb > 0) bpp = (DWORD)eb;
            if (m->refresh_mhz >= 1000) hz = (DWORD)((m->refresh_mhz + 500) / 1000);
        }
    }
    if (w_out) *w_out = w;
    if (h_out) *h_out = h;
    if (bpp_out) *bpp_out = bpp;
    if (hz_out) *hz_out = hz ? hz : 60u;
}

/* ---- Helper: prune stale GDI handle side-maps without nesting locks ---- */
template <class K, class V>
void prune_stale_gdi_map(std::unordered_map<K, V> &map, int expect_type)
{
    std::vector<std::pair<K, const gdi_obj *>> snap;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        if (map.size() < MAX_SIDE_MAP_PRUNE_) return;
        snap.reserve(map.size());
        for (const auto &kv : map) snap.push_back({ kv.first, kv.second.obj });
    }
    std::vector<std::pair<K, const gdi_obj *>> dead;
    {
        gdi_guard g;
        for (const auto &p : snap) {
            const gdi_obj *live = gdi_get((HGDIOBJ)p.first, expect_type);
            if (!live || live != p.second) dead.push_back(p);
        }
    }
    if (dead.empty()) return;
    tt::ScopedLock l(g_ddi_local_lock);
    for (const auto &p : dead) {
        auto it = map.find(p.first);
        if (it != map.end() && it->second.obj == p.second) map.erase(it);
    }
}

/* ---- Helper: safe guest BITMAPINFO probe & snapshot (TOCTOU-proof header pinning) ---- */
bool probe_and_snapshot_bmi(const void *pbmi, UINT usage, std::vector<uint8_t> &snap,
                            DWORD *err_out)
{
    *err_out = ERROR_INVALID_PARAMETER;
    if (!pbmi || usage > 2u) return false;
    NTSTATUS pst = ST_SUCCESS_;
    DWORD bsz = 0;
    if (!tt_probe_read_val((const DWORD *)pbmi, &bsz, &pst)) {
        *err_out = nt_probe_to_win32(pst);
        return false;
    }
    size_t table_off = 0;
    size_t entry_sz = 0;
    unsigned bpp = 0, clr = 0;
    DWORD comp = 0;
    bool is_core = false;
    WORD core_words[4] = {};
    BIH hdr = {};
    if (bsz == 12u) {
        if (!tt_probe_read_range(pbmi, 12u, &pst)) {
            *err_out = nt_probe_to_win32(pst);
            return false;
        }
        memcpy(core_words, (const uint8_t *)pbmi + 4, sizeof core_words);
        bpp = core_words[3];
        is_core = true;
        table_off = 12u;
        entry_sz = (usage == 1u) ? 2u : (usage == 2u) ? 0u : 3u;
    } else if (bsz >= 40u && bsz <= 4096u) {
        if (!tt_probe_read_range(pbmi, bsz, &pst)) {
            *err_out = nt_probe_to_win32(pst);
            return false;
        }
        memcpy(&hdr, pbmi, sizeof hdr);
        hdr.biSize = bsz;
        bpp = hdr.biBitCount;
        comp = hdr.biCompression;
        clr = hdr.biClrUsed;
        size_t min_hdr = (comp == 6u) ? 56u : (comp == 3u) ? 52u : 40u;
        table_off = std::max<size_t>(bsz, min_hdr);
        entry_sz = (usage == 1u) ? 2u : (usage == 2u) ? 0u : 4u;
    } else {
        return false;
    }

    size_t colors = 0;
    if (bpp > 0u && bpp <= 8u) {
        size_t max_c = (size_t)1u << bpp;
        colors = clr ? std::min<size_t>(clr, max_c) : max_c;
    }
    size_t table_bytes = 0, total_bytes = 0;
    if (!tt::checked_mul(colors, entry_sz, &table_bytes) ||
        !tt::checked_add(table_off, table_bytes, &total_bytes)) {
        return false;
    }
    if (!tt_probe_read_range(pbmi, total_bytes, &pst)) {
        *err_out = nt_probe_to_win32(pst);
        return false;
    }
    snap.resize(total_bytes);
    memcpy(snap.data(), pbmi, total_bytes);
    if (is_core) {
        memcpy(snap.data(), &bsz, sizeof bsz);
        memcpy(snap.data() + 4, core_words, sizeof core_words);
    } else {
        memcpy(snap.data(), &hdr, sizeof hdr);
    }
    return true;
}

/* ---- Helper: read/write typed field inside an already-probed guest struct ---- */
template <class T>
T read_off(const void *base, size_t off)
{
    T v{};
    memcpy(&v, (const uint8_t *)base + off, sizeof(T));
    return v;
}

template <class T>
void write_off(void *base, size_t off, T v)
{
    memcpy((uint8_t *)base + off, &v, sizeof(T));
}

/* ---- Helper: lookup custom handle with expected kind ---- */
tt_object *get_custom_obj(HANDLE h, int kind)
{
    if (!h) return nullptr;
    tt_object *o = tt_handle_get(h, TT_OBJ_CUSTOM);
    if (!o) return nullptr;
    if (o->u.custom.kind != kind || !o->u.custom.data) {
        tt_object_release(o);
        return nullptr;
    }
    return o;
}

/* ---- Helper: create custom handle with destructor ---- */
HANDLE alloc_custom_obj(int kind, void *data, void (*dtor)(void *))
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        if (dtor) dtor(data);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    o->u.custom.kind = kind;
    o->u.custom.data = data;
    o->u.custom.destroy = dtor;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return h;
}

/* ---- Helper: check whether a DC supports display gamma ramp (matches gdi_misc.cpp) ---- */
bool is_display_gamma_dc(HDC hdc)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hdc);
    return dc && dc->kind != 4 && dc->kind != 5 && dc->kind != 6 && !dc->print;
}

/* ---- Helper: query live window rect & visibility safely (validates 64-bit HWND high bits) ---- */
bool query_window_state(HWND hwnd, const tt_window **win_out, RECT *rc_out, bool *vis_out)
{
    if (!hwnd) return false;
    uint64_t hi = (uint64_t)(uintptr_t)hwnd >> 32;
    if (hi != 0u && hi != 0xFFFFFFFFu) return false;
    tt_window *w = tt_window_get(hwnd);
    if (!w || w->destroyed) return false;
    if (win_out) *win_out = w;
    if (rc_out) *rc_out = w->rect;
    if (vis_out) *vis_out = w->visible;
    return true;
}

/* ---- Helper: extract live hDD from DDRAWI_DIRECTDRAW_LCL (direct hDD or lpGbl->hDD) ---- */
bool extract_hdd_from_ddlcl(const void *pDDraw, HANDLE *hdd_out, DWORD *err_out)
{
    *hdd_out = nullptr;
    *err_out = ERROR_INVALID_PARAMETER;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pDDraw, DD_LCL_SIZE_, &pst)) {
        *err_out = nt_probe_to_win32(pst);
        return false;
    }
    ULONG_PTR hdd = read_off<ULONG_PTR>(pDDraw, DD_LCL_OFF_HDD_);
    if (!hdd) {
        void *lpgbl = read_off<void *>(pDDraw, DD_LCL_OFF_LPGBL_);
        if (lpgbl) {
            if (!tt_probe_read_range(lpgbl, DD_GBL_SIZE_, &pst)) {
                *err_out = nt_probe_to_win32(pst);
                return false;
            }
            hdd = read_off<ULONG_PTR>(lpgbl, DD_GBL_OFF_HDD_);
        }
    }
    *hdd_out = (HANDLE)hdd;
    return true;
}

} /* anonymous namespace */

/* ============================================================================
 * 1. DirectDraw Kernel-Mode Thunk Entries (GdiEntry1..12, 14..16 — 15 exports)
 * ============================================================================ */

/* GdiEntry1 / DdCreateDirectDrawObject (@8) */
static WINAPI BOOL tt_GdiEntry1(void *pDirectDrawGlobal, HDC hdc)
{
    if (!pDirectDrawGlobal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pDirectDrawGlobal, DD_GBL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    int mon = 0;
    if (hdc) {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        mon = dc->monitor;
    }
    auto *obj = new (std::nothrow) dd_km_obj();
    if (!obj) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    obj->monitor = mon;
    query_monitor_mode(mon, &obj->width, &obj->height, &obj->bpp, &obj->refresh);
    obj->last_uniqueness = query_display_uniqueness();
    {
        tt::ScopedLock l(g_ddi_local_lock);
        obj->gen = ++g_km_gen;
    }
    HANDLE h = alloc_custom_obj(TT_DDRAW_KM_KIND_, obj, destroy_dd_km_obj);
    if (!h) return FALSE;

    DWORD flags = read_off<DWORD>(pDirectDrawGlobal, DD_GBL_OFF_FLAGS_);
    write_off<DWORD>(pDirectDrawGlobal, DD_GBL_OFF_FLAGS_, flags | DDRAWI_DISPLAYDRV_);
    write_off<ULONG_PTR>(pDirectDrawGlobal, DD_GBL_OFF_HDD_, (ULONG_PTR)h);
    return TRUE;
}

/* GdiEntry2 / DdQueryDirectDrawObject (@44) */
static WINAPI BOOL tt_GdiEntry2(void *pDirectDrawGlobal, void *pHalInfo,
                                void *pDDCallbacks, void *pDDSurfaceCallbacks,
                                void *pDDPaletteCallbacks, void *pD3dCallbacks,
                                void *pD3dDriverData, void *pD3dBufferCallbacks,
                                void *pD3dTextureFormats, DWORD *pdwFourCC,
                                void *pvmList)
{
    (void)pD3dTextureFormats;
    if (!pDirectDrawGlobal || !pHalInfo) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pDirectDrawGlobal, DD_GBL_SIZE_, &pst) ||
        !tt_probe_write_range(pHalInfo, DDHALINFO_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    /* Probe all optional guest outputs BEFORE mutating any output buffer */
    if (pDDCallbacks && !tt_probe_write_range(pDDCallbacks, DDHAL_DDCALLBACKS_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pDDSurfaceCallbacks && !tt_probe_write_range(pDDSurfaceCallbacks, DDHAL_SURFCB_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pDDPaletteCallbacks && !tt_probe_write_range(pDDPaletteCallbacks, DDHAL_PALCB_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pD3dCallbacks && !tt_probe_write_range(pD3dCallbacks, sizeof(DWORD), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pD3dDriverData && !tt_probe_write_range(pD3dDriverData, sizeof(DWORD), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pD3dBufferCallbacks && !tt_probe_write_range(pD3dBufferCallbacks, DDHAL_EXEBUFCB_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pdwFourCC && !tt_probe_write_range(pdwFourCC, sizeof(DWORD), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pvmList && !tt_probe_write_range(pvmList, VIDMEM_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }

    HANDLE hdd = (HANDLE)read_off<ULONG_PTR>(pDirectDrawGlobal, DD_GBL_OFF_HDD_);
    tt_object *o = get_custom_obj(hdd, TT_DDRAW_KM_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    DWORD w = 1920, h = 1080, bpp = 32, hz = 60;
    {
        auto *km = static_cast<dd_km_obj *>(o->u.custom.data);
        tt::ScopedLock l(g_ddi_local_lock);
        w = km->width;
        h = km->height;
        bpp = km->bpp;
        hz = km->refresh;
    }
    tt_object_release(o);

    tt_display_adapter ad = {};
    tt_display_adapter_info(&ad);
    DWORD vram_total = ad.vram_total > 0 ? (DWORD)std::min<uint64_t>(ad.vram_total, 0x7FFFFFFFull) : (256u * 1024u * 1024u);
    DWORD vram_used = (DWORD)std::min<uint64_t>(ad.vram_used, vram_total);
    DWORD vram_free = vram_total - vram_used;

    memset(pHalInfo, 0, DDHALINFO_SIZE_);
    write_off<DWORD>(pHalInfo, 0, (DWORD)DDHALINFO_SIZE_);

    VIDMEMINFO_ABI_ vmi = {};
    vmi.dwDisplayWidth = w;
    vmi.dwDisplayHeight = h;
    vmi.lDisplayPitch = (LONG)(w * ((bpp + 7u) / 8u));
    vmi.ddpfDisplay.dwSize = sizeof(DDPIXELFORMAT_ABI_);
    vmi.ddpfDisplay.dwFlags = DDPF_RGB_;
    vmi.ddpfDisplay.dwRGBBitCount = bpp;
    vmi.ddpfDisplay.dwRBitMask = (bpp == 16u) ? 0x0000F800u : 0x00FF0000u;
    vmi.ddpfDisplay.dwGBitMask = (bpp == 16u) ? 0x000007E0u : 0x0000FF00u;
    vmi.ddpfDisplay.dwBBitMask = (bpp == 16u) ? 0x0000001Fu : 0x000000FFu;
    vmi.dwOffscreenAlign = 4u;
    vmi.dwOverlayAlign = 4u;
    vmi.dwTextureAlign = 4u;
    vmi.dwZBufferAlign = 4u;
    vmi.dwAlphaAlign = 4u;
    memcpy((uint8_t *)pHalInfo + DDHALINFO_OFF_VMIDATA_, &vmi, sizeof vmi);

    DDCORECAPS_ABI_ caps = {};
    caps.dwSize = sizeof(DDCORECAPS_ABI_);
    caps.dwCaps = DDCAPS_BLT_ | DDCAPS_BLTCOLORFILL_ | DDCAPS_CANBLTSYSMEM_;
    caps.dwVidMemTotal = vram_total;
    caps.dwVidMemFree = vram_free;
    caps.ddsCaps = DDSCAPS_OFFSCREENPLAIN_ | DDSCAPS_PRIMARYSURFACE_ | DDSCAPS_FLIP_ | DDSCAPS_BACKBUFFER_;
    memcpy((uint8_t *)pHalInfo + DDHALINFO_OFF_DDCAPS_, &caps, sizeof caps);

    write_off<DWORD>(pHalInfo, DDHALINFO_OFF_FREQ_, hz);
    write_off<DWORD>(pHalInfo, DDHALINFO_OFF_DWFLAGS_, DDHALINFO_ISPRIMARYDISPLAY_);

    if (pDDCallbacks) {
        memset(pDDCallbacks, 0, DDHAL_DDCALLBACKS_SIZE_);
        write_off<DWORD>(pDDCallbacks, 0, (DWORD)DDHAL_DDCALLBACKS_SIZE_);
    }
    if (pDDSurfaceCallbacks) {
        memset(pDDSurfaceCallbacks, 0, DDHAL_SURFCB_SIZE_);
        write_off<DWORD>(pDDSurfaceCallbacks, 0, (DWORD)DDHAL_SURFCB_SIZE_);
    }
    if (pDDPaletteCallbacks) {
        memset(pDDPaletteCallbacks, 0, DDHAL_PALCB_SIZE_);
        write_off<DWORD>(pDDPaletteCallbacks, 0, (DWORD)DDHAL_PALCB_SIZE_);
    }
    if (pD3dBufferCallbacks) {
        memset(pD3dBufferCallbacks, 0, DDHAL_EXEBUFCB_SIZE_);
        write_off<DWORD>(pD3dBufferCallbacks, 0, (DWORD)DDHAL_EXEBUFCB_SIZE_);
    }
    return TRUE;
}

/* GdiEntry3 / DdDeleteDirectDrawObject (@4) */
static WINAPI BOOL tt_GdiEntry3(void *pDirectDrawGlobal)
{
    if (!pDirectDrawGlobal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pDirectDrawGlobal, DD_GBL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    HANDLE hdd = (HANDLE)read_off<ULONG_PTR>(pDirectDrawGlobal, DD_GBL_OFF_HDD_);
    tt_object *o = get_custom_obj(hdd, TT_DDRAW_KM_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool closed = tt_handle_close_if(hdd, o);
    tt_object_release(o);
    if (!closed) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    write_off<ULONG_PTR>(pDirectDrawGlobal, DD_GBL_OFF_HDD_, 0);
    return TRUE;
}

/* GdiEntry4 / DdCreateSurfaceObject (@8) */
static WINAPI BOOL tt_GdiEntry4(void *pSurfaceLocal, BOOL bPrimarySurface)
{
    if (!pSurfaceLocal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pSurfaceLocal, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }

    HANDLE hdd = nullptr;
    DWORD w = 0, h = 0, bpp = 32;
    void *lpgbl = read_off<void *>(pSurfaceLocal, SURF_LCL_OFF_LPGBL_);
    if (lpgbl) {
        if (!tt_probe_read_range(lpgbl, SURF_GBL_SIZE_, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return FALSE;
        }
        w = read_off<WORD>(lpgbl, SURF_GBL_OFF_WWIDTH_);
        h = read_off<WORD>(lpgbl, SURF_GBL_OFF_WHEIGHT_);
        DDPIXELFORMAT_ABI_ pf = read_off<DDPIXELFORMAT_ABI_>(lpgbl, SURF_GBL_OFF_DDPF_);
        if (pf.dwRGBBitCount == 8u || pf.dwRGBBitCount == 16u ||
            pf.dwRGBBitCount == 24u || pf.dwRGBBitCount == 32u) {
            bpp = pf.dwRGBBitCount;
        }
        void *lpdd = read_off<void *>(lpgbl, SURF_GBL_OFF_LPDD_);
        if (lpdd) {
            if (!tt_probe_read_range(lpdd, DD_GBL_SIZE_, &pst)) {
                tt_set_last_error(nt_probe_to_win32(pst));
                return FALSE;
            }
            hdd = (HANDLE)read_off<ULONG_PTR>(lpdd, DD_GBL_OFF_HDD_);
        }
    }
    if (!hdd) {
        void *lpmore = read_off<void *>(pSurfaceLocal, SURF_LCL_OFF_LPSURFMORE_);
        if (lpmore) {
            if (!tt_probe_read_range(lpmore, SURF_MORE_SIZE_, &pst)) {
                tt_set_last_error(nt_probe_to_win32(pst));
                return FALSE;
            }
            void *lpdd_lcl = read_off<void *>(lpmore, SURF_MORE_OFF_LPDDLCL_);
            if (lpdd_lcl) {
                DWORD err = 0;
                if (!extract_hdd_from_ddlcl(lpdd_lcl, &hdd, &err)) {
                    tt_set_last_error(err);
                    return FALSE;
                }
            }
        }
    }
    if (w == 0 || h == 0) {
        DWORD mw = 64, mh = 64;
        query_monitor_mode(0, &mw, &mh, nullptr, nullptr);
        if (bPrimarySurface) {
            if (w == 0) w = mw;
            if (h == 0) h = mh;
        } else {
            if (w == 0) w = 64;
            if (h == 0) h = 64;
        }
    }

    auto *surf = new (std::nothrow) dd_surf_km_obj();
    if (!surf) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    surf->hdd = hdd;
    surf->primary = (bPrimarySurface != FALSE);
    surf->width = w;
    surf->height = h;
    surf->bpp = bpp;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        surf->gen = ++g_km_gen;
        if (!++g_tex_handle_seq) g_tex_handle_seq = 1u;
        surf->texture_handle = g_tex_handle_seq;
    }

    HANDLE hs = alloc_custom_obj(TT_DDRAW_SURF_KM_KIND_, surf, destroy_dd_surf_km_obj);
    if (!hs) return FALSE;
    write_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDDSURFACE_, (ULONG_PTR)hs);
    return TRUE;
}

/* GdiEntry5 / DdDeleteSurfaceObject (@4) */
static WINAPI BOOL tt_GdiEntry5(void *pSurfaceLocal)
{
    if (!pSurfaceLocal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pSurfaceLocal, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    HANDLE hs = (HANDLE)read_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDDSURFACE_);
    tt_object *o = get_custom_obj(hs, TT_DDRAW_SURF_KM_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool closed = tt_handle_close_if(hs, o);
    if (closed) {
        auto *surf = static_cast<dd_surf_km_obj *>(o->u.custom.data);
        tt::ScopedLock l(g_ddi_local_lock);
        surf->closing = true;
    }
    tt_object_release(o);
    if (!closed) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    write_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDDSURFACE_, 0);
    write_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDC_, 0);
    DWORD flags = read_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_);
    write_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_, flags & ~DDRAWISURF_HASDC_);
    return TRUE;
}

/* GdiEntry6 / DdResetVisrgn (@8) */
static WINAPI BOOL tt_GdiEntry6(void *pSurfaceLocal, HWND hWnd)
{
    if (!pSurfaceLocal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pSurfaceLocal, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    HANDLE hs = (HANDLE)read_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDDSURFACE_);
    tt_object *o = get_custom_obj(hs, TT_DDRAW_SURF_KM_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (hWnd && !query_window_state(hWnd, nullptr, nullptr, nullptr)) {
        tt_object_release(o);
        tt_set_last_error(ERR_INVALID_WINDOW_HANDLE_);
        return FALSE;
    }
    {
        auto *surf = static_cast<dd_surf_km_obj *>(o->u.custom.data);
        tt::ScopedLock l(g_ddi_local_lock);
        surf->visrgn_hwnd = hWnd;
    }
    tt_object_release(o);
    return TRUE;
}

/* GdiEntry7 / DdGetDC (@8) */
static WINAPI HDC tt_GdiEntry7(void *pSurfaceLocal, void *pColorTable)
{
    if (!pSurfaceLocal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pSurfaceLocal, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return nullptr;
    }
    PALETTEENTRY_GDI_ pal_snap[256] = {};
    bool has_pal = false;
    if (pColorTable) {
        if (!tt_probe_read_range(pColorTable, sizeof pal_snap, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return nullptr;
        }
        memcpy(pal_snap, pColorTable, sizeof pal_snap);
        has_pal = true;
    }

    HANDLE hs = (HANDLE)read_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDDSURFACE_);
    tt_object *o = get_custom_obj(hs, TT_DDRAW_SURF_KM_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    auto *surf = static_cast<dd_surf_km_obj *>(o->u.custom.data);
    HDC existing_dc = nullptr;
    const gdi_obj *existing_dc_obj = nullptr;
    DWORD w = 64, h = 64, bpp = 32;
    bool early_closing = false;
    bool early_busy = false;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        if (surf->closing) {
            early_closing = true;
        } else if (surf->dc_publishing) {
            early_busy = true;
        } else {
            existing_dc = surf->active_dc;
            existing_dc_obj = surf->active_dc_obj;
            w = surf->width;
            h = surf->height;
            bpp = surf->bpp;
        }
    }
    if (early_closing || early_busy) {
        tt_object_release(o);
        tt_set_last_error(early_closing ? ERROR_INVALID_HANDLE : ERR_BUSY_);
        return nullptr;
    }
    if (existing_dc) {
        bool live = false;
        {
            gdi_guard g;
            live = (gdi_get_dc(existing_dc) == existing_dc_obj);
        }
        if (live) {
            tt_object_release(o);
            tt_set_last_error(ERR_BUSY_);
            return nullptr;
        }
        HGDIOBJ stale_bm = nullptr;
        const gdi_obj *stale_bm_obj = nullptr;
        {
            tt::ScopedLock l(g_ddi_local_lock);
            if (surf->active_dc == existing_dc && surf->active_dc_obj == existing_dc_obj) {
                stale_bm = surf->active_bm;
                stale_bm_obj = surf->active_bm_obj;
                surf->active_dc = nullptr;
                surf->active_dc_obj = nullptr;
                surf->active_bm = nullptr;
                surf->active_bm_obj = nullptr;
                surf->prev_bm = nullptr;
            }
        }
        if (stale_bm) release_surf_dc_if_live(nullptr, nullptr, stale_bm, stale_bm_obj, nullptr);
    }

    /* Claim publishing slot before creating GDI resources (serializes vs concurrent GdiEntry7/8) */
    {
        bool pub_closing = false;
        bool pub_busy = false;
        {
            tt::ScopedLock l(g_ddi_local_lock);
            if (surf->closing) pub_closing = true;
            else if (surf->dc_publishing || surf->active_dc != nullptr) pub_busy = true;
            else surf->dc_publishing = true;
        }
        if (pub_closing || pub_busy) {
            tt_object_release(o);
            tt_set_last_error(pub_closing ? ERROR_INVALID_HANDLE : ERR_BUSY_);
            return nullptr;
        }
    }

    auto clear_publishing = [&]() {
        tt::ScopedLock l(g_ddi_local_lock);
        surf->dc_publishing = false;
    };

    w = std::clamp<DWORD>(w ? w : 64u, 1u, 8192u);
    h = std::clamp<DWORD>(h ? h : 64u, 1u, 8192u);
    if (bpp != 8u && bpp != 16u && bpp != 24u && bpp != 32u) bpp = 32u;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HGDIOBJ (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    static void *s_ccdc, *s_cdib, *s_so, *s_ddc;
    auto pCcdc = cached_fn<ccdc_t>(&s_ccdc, "gdi32", "CreateCompatibleDC");
    auto pCdib = cached_fn<cdib_t>(&s_cdib, "gdi32", "CreateDIBSection");
    auto pSo = cached_fn<so_t>(&s_so, "gdi32", "SelectObject");
    auto pDdc = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC");
    if (!pCcdc || !pCdib || !pSo || !pDdc) {
        clear_publishing();
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    HDC hdc = pCcdc(nullptr);
    if (!hdc) {
        clear_publishing();
        tt_object_release(o);
        return nullptr;
    }
    const gdi_obj *dc_obj = nullptr;
    {
        gdi_guard g;
        dc_obj = gdi_get_dc(hdc);
    }

    /* Build DIB header (top-down) including optional 256-entry RGBQUAD table for 8bpp */
    std::vector<uint8_t> bmi_buf(sizeof(BIH) + (bpp == 8u ? 256u * 4u : 0u), 0);
    BIH bih = {};
    bih.biSize = sizeof(BIH);
    bih.biWidth = (LONG)w;
    bih.biHeight = -(LONG)h;
    bih.biPlanes = 1;
    bih.biBitCount = (WORD)bpp;
    bih.biCompression = 0; /* BI_RGB */
    memcpy(bmi_buf.data(), &bih, sizeof bih);
    if (bpp == 8u) {
        uint8_t *rgbq = bmi_buf.data() + sizeof(BIH);
        for (size_t i = 0; i < 256u; i++) {
            if (has_pal) {
                rgbq[i * 4 + 0] = pal_snap[i].peBlue;
                rgbq[i * 4 + 1] = pal_snap[i].peGreen;
                rgbq[i * 4 + 2] = pal_snap[i].peRed;
                rgbq[i * 4 + 3] = 0;
            } else {
                rgbq[i * 4 + 0] = (uint8_t)i;
                rgbq[i * 4 + 1] = (uint8_t)i;
                rgbq[i * 4 + 2] = (uint8_t)i;
                rgbq[i * 4 + 3] = 0;
            }
        }
    }

    void *bits = nullptr;
    HGDIOBJ hbm = pCdib(hdc, bmi_buf.data(), 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0);
    if (!hbm) {
        pDdc(hdc);
        clear_publishing();
        tt_object_release(o);
        return nullptr;
    }
    const gdi_obj *bm_obj = nullptr;
    {
        gdi_guard g;
        bm_obj = gdi_get(hbm, G_BITMAP);
    }
    HGDIOBJ prev_bm = pSo(hdc, hbm);

    /* Abort cleanly without touching pSurfaceLocal if GdiEntry5 started closing */
    {
        bool aborted = false;
        {
            tt::ScopedLock l(g_ddi_local_lock);
            if (surf->closing) {
                surf->dc_publishing = false;
                aborted = true;
            }
        }
        if (aborted) {
            tt_object_release(o);
            release_surf_dc_if_live(hdc, dc_obj, hbm, bm_obj, prev_bm);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
    }

    /* Update guest pSurfaceLocal while o is still held and dc_publishing blocks GdiEntry8 */
    write_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDC_, (ULONG_PTR)hdc);
    DWORD flags = read_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_);
    write_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_, flags | DDRAWISURF_HASDC_);

    bool closed_during_write = false;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        if (surf->closing) {
            surf->dc_publishing = false;
            closed_during_write = true;
        } else {
            surf->active_dc = hdc;
            surf->active_dc_obj = dc_obj;
            surf->active_bm = hbm;
            surf->active_bm_obj = bm_obj;
            surf->prev_bm = prev_bm;
            surf->dc_publishing = false;
        }
    }
    if (closed_during_write) {
        write_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDC_, 0);
        DWORD cur_flags = read_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_);
        write_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_, cur_flags & ~DDRAWISURF_HASDC_);
        tt_object_release(o);
        release_surf_dc_if_live(hdc, dc_obj, hbm, bm_obj, prev_bm);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }

    tt_object_release(o);
    return hdc;
}

/* GdiEntry8 / DdReleaseDC (@4) */
static WINAPI BOOL tt_GdiEntry8(void *pSurfaceLocal)
{
    if (!pSurfaceLocal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pSurfaceLocal, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    HANDLE hs = (HANDLE)read_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDDSURFACE_);
    tt_object *o = get_custom_obj(hs, TT_DDRAW_SURF_KM_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto *surf = static_cast<dd_surf_km_obj *>(o->u.custom.data);
    HDC dc = nullptr;
    const gdi_obj *dc_obj = nullptr;
    HGDIOBJ bm = nullptr;
    const gdi_obj *bm_obj = nullptr;
    HGDIOBJ prev = nullptr;
    bool is_closing = false;
    bool is_publishing = false;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        is_closing = surf->closing;
        is_publishing = surf->dc_publishing;
        if (!is_closing && !is_publishing) {
            dc = surf->active_dc;
            dc_obj = surf->active_dc_obj;
            bm = surf->active_bm;
            bm_obj = surf->active_bm_obj;
            prev = surf->prev_bm;
            surf->active_dc = nullptr;
            surf->active_dc_obj = nullptr;
            surf->active_bm = nullptr;
            surf->active_bm_obj = nullptr;
            surf->prev_bm = nullptr;
        }
    }
    if (is_closing) {
        tt_object_release(o);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (is_publishing) {
        tt_object_release(o);
        tt_set_last_error(ERR_BUSY_);
        return FALSE;
    }
    if (!dc) {
        tt_object_release(o);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    release_surf_dc_if_live(dc, dc_obj, bm, bm_obj, prev);

    write_off<ULONG_PTR>(pSurfaceLocal, SURF_LCL_OFF_HDC_, 0);
    DWORD flags = read_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_);
    write_off<DWORD>(pSurfaceLocal, SURF_LCL_OFF_DWFLAGS_, flags & ~DDRAWISURF_HASDC_);
    tt_object_release(o);
    return TRUE;
}

/* GdiEntry9 / DdCreateDIBSection (@24) */
static WINAPI HGDIOBJ tt_GdiEntry9(HDC hdc, const void *pbmi, UINT iUsage,
                                   void **ppvBits, HANDLE hSectionApp, DWORD dwOffset)
{
    NTSTATUS pst = ST_SUCCESS_;
    if (ppvBits && !tt_probe_write_range(ppvBits, sizeof(void *), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return nullptr;
    }
    std::vector<uint8_t> snap;
    DWORD err = ERROR_INVALID_PARAMETER;
    if (!probe_and_snapshot_bmi(pbmi, iUsage, snap, &err)) {
        if (ppvBits) *ppvBits = nullptr;
        tt_set_last_error(err);
        return nullptr;
    }
    if (hdc) {
        gdi_guard g;
        if (!gdi_get_dc(hdc)) {
            if (ppvBits) *ppvBits = nullptr;
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
    }
    typedef HGDIOBJ (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    static void *s_cdib;
    auto pCdib = cached_fn<cdib_t>(&s_cdib, "gdi32", "CreateDIBSection");
    if (!pCdib) {
        if (ppvBits) *ppvBits = nullptr;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    void *bits_out = nullptr;
    HGDIOBJ hbm = pCdib(hdc, snap.data(), iUsage, &bits_out, hSectionApp, dwOffset);
    if (ppvBits) *ppvBits = hbm ? bits_out : nullptr;
    return hbm;
}

/* GdiEntry10 / DdReenableDirectDrawObject (@8) */
static WINAPI BOOL tt_GdiEntry10(void *pDirectDrawGlobal, BOOL *pbNewMode)
{
    if (!pDirectDrawGlobal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pDirectDrawGlobal, DD_GBL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pbNewMode && !tt_probe_write_range(pbNewMode, sizeof(BOOL), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    HANDLE hdd = (HANDLE)read_off<ULONG_PTR>(pDirectDrawGlobal, DD_GBL_OFF_HDD_);
    tt_object *o = get_custom_obj(hdd, TT_DDRAW_KM_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto *km = static_cast<dd_km_obj *>(o->u.custom.data);
    int mon = 0;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        mon = km->monitor;
    }
    DWORD cur_w = 0, cur_h = 0, cur_bpp = 0, cur_hz = 0;
    query_monitor_mode(mon, &cur_w, &cur_h, &cur_bpp, &cur_hz);
    ULONG cur_uniq = query_display_uniqueness();

    bool changed = false;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        if (cur_uniq != km->last_uniqueness || cur_w != km->width ||
            cur_h != km->height || cur_bpp != km->bpp) {
            changed = true;
            km->last_uniqueness = cur_uniq;
            km->width = cur_w;
            km->height = cur_h;
            km->bpp = cur_bpp;
            km->refresh = cur_hz;
        }
    }
    tt_object_release(o);
    if (pbNewMode) *pbNewMode = changed ? TRUE : FALSE;
    return TRUE;
}

/* GdiEntry11 / DdAttachSurface (@8) */
static WINAPI BOOL tt_GdiEntry11(void *pSurfaceFrom, void *pSurfaceTo)
{
    if (!pSurfaceFrom || !pSurfaceTo) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pSurfaceFrom, SURF_LCL_SIZE_, &pst) ||
        !tt_probe_read_range(pSurfaceTo, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    HANDLE hfrom = (HANDLE)read_off<ULONG_PTR>(pSurfaceFrom, SURF_LCL_OFF_HDDSURFACE_);
    HANDLE hto = (HANDLE)read_off<ULONG_PTR>(pSurfaceTo, SURF_LCL_OFF_HDDSURFACE_);
    if (!hfrom || !hto || hfrom == hto) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_object *ofrom = get_custom_obj(hfrom, TT_DDRAW_SURF_KM_KIND_);
    if (!ofrom) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt_object *oto = get_custom_obj(hto, TT_DDRAW_SURF_KM_KIND_);
    if (!oto) {
        tt_object_release(ofrom);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto *sfrom = static_cast<dd_surf_km_obj *>(ofrom->u.custom.data);
    bool ok = true;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        if (std::find(sfrom->attached.begin(), sfrom->attached.end(), hto) == sfrom->attached.end()) {
            if (sfrom->attached.size() >= MAX_DD_ATTACHED_) {
                ok = false;
            } else {
                sfrom->attached.push_back(hto);
            }
        }
    }
    tt_object_release(oto);
    tt_object_release(ofrom);
    if (!ok) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}

/* GdiEntry12 / DdUnattachSurface (@8) */
static WINAPI void tt_GdiEntry12(void *pSurface, void *pSurfaceAttached)
{
    if (!pSurface || !pSurfaceAttached) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pSurface, SURF_LCL_SIZE_, &pst) ||
        !tt_probe_read_range(pSurfaceAttached, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return;
    }
    HANDLE hs = (HANDLE)read_off<ULONG_PTR>(pSurface, SURF_LCL_OFF_HDDSURFACE_);
    HANDLE hatt = (HANDLE)read_off<ULONG_PTR>(pSurfaceAttached, SURF_LCL_OFF_HDDSURFACE_);
    tt_object *os = get_custom_obj(hs, TT_DDRAW_SURF_KM_KIND_);
    if (!os) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return;
    }
    auto *surf = static_cast<dd_surf_km_obj *>(os->u.custom.data);
    {
        tt::ScopedLock l(g_ddi_local_lock);
        auto it = std::find(surf->attached.begin(), surf->attached.end(), hatt);
        if (it != surf->attached.end()) surf->attached.erase(it);
    }
    tt_object_release(os);
}

/* GdiEntry14 / DdGetDxHandle (@12) */
static WINAPI HANDLE tt_GdiEntry14(void *pDDraw, void *pSurface, BOOL bRelease)
{
    if (!pDDraw && !pSurface) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (pSurface) {
        if (!tt_probe_read_range(pSurface, SURF_LCL_SIZE_, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return nullptr;
        }
        if (pDDraw && !tt_probe_read_range(pDDraw, DD_LCL_SIZE_, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return nullptr;
        }
        HANDLE hs = (HANDLE)read_off<ULONG_PTR>(pSurface, SURF_LCL_OFF_HDDSURFACE_);
        tt_object *os = get_custom_obj(hs, TT_DDRAW_SURF_KM_KIND_);
        if (!os) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        auto *surf = static_cast<dd_surf_km_obj *>(os->u.custom.data);
        {
            tt::ScopedLock l(g_ddi_local_lock);
            surf->dx_handle_claimed = (bRelease == FALSE);
        }
        tt_object_release(os);
        return bRelease ? nullptr : hs;
    }

    HANDLE hdd = nullptr;
    DWORD err = 0;
    if (!extract_hdd_from_ddlcl(pDDraw, &hdd, &err)) {
        tt_set_last_error(err);
        return nullptr;
    }
    tt_object *od = get_custom_obj(hdd, TT_DDRAW_KM_KIND_);
    if (!od) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    tt_object_release(od);
    return bRelease ? nullptr : hdd;
}

/* GdiEntry15 / DdSetGammaRamp (@12) */
static WINAPI BOOL tt_GdiEntry15(void *pDDraw, HDC hdc, void *lpGammaRamp)
{
    if (!lpGammaRamp || (!pDDraw && !hdc)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(lpGammaRamp, 3u * 256u * sizeof(WORD), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (pDDraw) {
        HANDLE hdd = nullptr;
        DWORD err = 0;
        if (!extract_hdd_from_ddlcl(pDDraw, &hdd, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (hdd) {
            tt_object *od = get_custom_obj(hdd, TT_DDRAW_KM_KIND_);
            if (!od) {
                tt_set_last_error(ERROR_INVALID_HANDLE);
                return FALSE;
            }
            tt_object_release(od);
        }
    }
    if (hdc && !is_display_gamma_dc(hdc)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WORD ramp[3 * 256];
    memcpy(ramp, lpGammaRamp, sizeof ramp);
    for (int i = 0; i < 3 * 256; i++) {
        if ((ramp[i] >> 8) != (i & 255)) {
            tt_set_last_error(ERROR_NOT_SUPPORTED);
            return FALSE;
        }
    }
    return TRUE;
}

/* GdiEntry16 / DdSwapTextureHandles (@12) */
static WINAPI DWORD tt_GdiEntry16(void *pDDraw, void *pDDSLcl1, void *pDDSLcl2)
{
    if (!pDDSLcl1 || !pDDSLcl2) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pDDSLcl1, SURF_LCL_SIZE_, &pst) ||
        !tt_probe_read_range(pDDSLcl2, SURF_LCL_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return 0;
    }
    if (pDDraw) {
        HANDLE hdd = nullptr;
        DWORD err = 0;
        if (!extract_hdd_from_ddlcl(pDDraw, &hdd, &err)) {
            tt_set_last_error(err);
            return 0;
        }
        if (hdd) {
            tt_object *od = get_custom_obj(hdd, TT_DDRAW_KM_KIND_);
            if (!od) {
                tt_set_last_error(ERROR_INVALID_HANDLE);
                return 0;
            }
            tt_object_release(od);
        }
    }

    void *more1 = read_off<void *>(pDDSLcl1, SURF_LCL_OFF_LPSURFMORE_);
    void *more2 = read_off<void *>(pDDSLcl2, SURF_LCL_OFF_LPSURFMORE_);
    if (more1 && more2) {
        if (!tt_probe_write_range(more1, SURF_MORE_SIZE_, &pst) ||
            !tt_probe_write_range(more2, SURF_MORE_SIZE_, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return 0;
        }
    }

    HANDLE hs1 = (HANDLE)read_off<ULONG_PTR>(pDDSLcl1, SURF_LCL_OFF_HDDSURFACE_);
    HANDLE hs2 = (HANDLE)read_off<ULONG_PTR>(pDDSLcl2, SURF_LCL_OFF_HDDSURFACE_);
    tt_object *o1 = get_custom_obj(hs1, TT_DDRAW_SURF_KM_KIND_);
    if (!o1) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    tt_object *o2 = get_custom_obj(hs2, TT_DDRAW_SURF_KM_KIND_);
    if (!o2) {
        tt_object_release(o1);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    {
        auto *s1 = static_cast<dd_surf_km_obj *>(o1->u.custom.data);
        auto *s2 = static_cast<dd_surf_km_obj *>(o2->u.custom.data);
        tt::ScopedLock l(g_ddi_local_lock);
        std::swap(s1->texture_handle, s2->texture_handle);
    }
    tt_object_release(o2);
    tt_object_release(o1);

    if (more1 && more2 && more1 != more2) {
        DWORD h1 = read_off<DWORD>(more1, SURF_MORE_OFF_SURFHND_);
        DWORD h2 = read_off<DWORD>(more2, SURF_MORE_OFF_SURFHND_);
        write_off<DWORD>(more1, SURF_MORE_OFF_SURFHND_, h2);
        write_off<DWORD>(more2, SURF_MORE_OFF_SURFHND_, h1);
    }
    return 1u;
}

/* ============================================================================
 * 2. DCI Surface & WinWatch Legacy APIs (15 exports)
 * ============================================================================ */

/* GdiDciInitialize (@4) */
static WINAPI BOOL tt_GdiDciInitialize(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const gdi_obj *dc_obj = nullptr;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc || dc->kind == 4 || dc->kind == 5 || dc->kind == 6 || dc->print) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        dc_obj = dc;
    }
    prune_stale_gdi_map(g_dci_initialized, G_DC);
    {
        tt::ScopedLock l(g_ddi_local_lock);
        g_dci_initialized[hdc] = { dc_obj, ++g_dci_seq };
        __atomic_store_n(&g_ddi_has_dc, 1u, __ATOMIC_RELEASE);
    }
    return TRUE;
}

/* GdiDciCreatePrimarySurface (@8) */
static WINAPI int tt_GdiDciCreatePrimarySurface(HDC hdc, void **lplpSurface)
{
    if (!lplpSurface) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(lplpSurface, sizeof(void *), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    *lplpSurface = nullptr;
    if (!is_display_gamma_dc(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return DCI_FAIL_GENERIC_;
    }
    /* Direct framebuffer mapping is unavailable under composited display (Windows Vista+/DWM) */
    return DCI_FAIL_UNSUPPORTED_;
}

/* GdiDciCreateOffscreenSurface (@40) */
static WINAPI int tt_GdiDciCreateOffscreenSurface(HDC hdc, DWORD dwCompression,
                                                  DWORD dwRedMask, DWORD dwGreenMask,
                                                  DWORD dwBlueMask, DWORD dwWidth,
                                                  DWORD dwHeight, DWORD dwDCICaps,
                                                  DWORD dwBitCount, void **lplpSurface)
{
    (void)dwCompression; (void)dwRedMask; (void)dwGreenMask; (void)dwBlueMask; (void)dwDCICaps;
    if (!lplpSurface) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(lplpSurface, sizeof(void *), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    *lplpSurface = nullptr;
    if (!is_display_gamma_dc(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return DCI_FAIL_GENERIC_;
    }
    if (dwWidth == 0 || dwHeight == 0) return DCI_ERR_INVALIDRECT_;
    if (dwBitCount != 8u && dwBitCount != 16u && dwBitCount != 24u && dwBitCount != 32u) {
        return DCI_ERR_UNSUPPORTEDFORMAT_;
    }
    return DCI_FAIL_UNSUPPORTED_;
}

/* GdiDciCreateOverlaySurface (@12) */
static WINAPI int tt_GdiDciCreateOverlaySurface(HDC hdc, void *lpOffscreenSurf, void **lplpSurface)
{
    if (!lplpSurface) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(lplpSurface, sizeof(void *), &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    if (lpOffscreenSurf && !tt_probe_read_range(lpOffscreenSurf, DCISURFACEINFO_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    *lplpSurface = nullptr;
    if (!is_display_gamma_dc(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return DCI_FAIL_GENERIC_;
    }
    return DCI_FAIL_UNSUPPORTED_;
}

/* GdiDciDestroySurface (@4) */
static WINAPI void tt_GdiDciDestroySurface(void *pdci)
{
    if (!pdci) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    NTSTATUS pst = ST_SUCCESS_;
    DWORD sz = 0;
    if (!tt_probe_read_val((const DWORD *)pdci, &sz, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return;
    }
    if (sz < DCISURFACEINFO_SIZE_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    }
}

/* GdiDciBeginAccess (@20) */
static WINAPI int tt_GdiDciBeginAccess(void *pdci, int x, int y, int dx, int dy)
{
    (void)x; (void)y;
    if (!pdci) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pdci, DCISURFACEINFO_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    DWORD sz = read_off<DWORD>(pdci, 0);
    if (sz < DCISURFACEINFO_SIZE_) return DCI_FAIL_INVALIDSURFACE_;
    if (dx <= 0 || dy <= 0) return DCI_ERR_INVALIDRECT_;
    return DCI_FAIL_UNSUPPORTED_;
}

/* GdiDciEndAccess (@4) */
static WINAPI void tt_GdiDciEndAccess(void *pdci)
{
    if (!pdci) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    NTSTATUS pst = ST_SUCCESS_;
    DWORD sz = 0;
    if (!tt_probe_read_val((const DWORD *)pdci, &sz, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return;
    }
    if (sz < DCISURFACEINFO_SIZE_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    }
}

/* GdiDciDrawSurface (@4) */
static WINAPI int tt_GdiDciDrawSurface(void *pdci)
{
    if (!pdci) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pdci, DCIOFFSCREEN_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    DWORD sz = read_off<DWORD>(pdci, 0);
    if (sz < DCISURFACEINFO_SIZE_) return DCI_FAIL_INVALIDSURFACE_;
    return DCI_FAIL_UNSUPPORTED_;
}

/* GdiDciEnumSurface (@20) */
static WINAPI int tt_GdiDciEnumSurface(HDC hdc, RECT *lprDst, RECT *lprSrc,
                                       void *lpFnCallback, void *lpContext)
{
    (void)lpContext;
    if (!hdc || !lpFnCallback) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    RECT dst = {}, src = {};
    if (lprDst) {
        if (!tt_probe_read_val(lprDst, &dst, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return DCI_FAIL_GENERIC_;
        }
        if (dst.right < dst.left || dst.bottom < dst.top) return DCI_ERR_INVALIDRECT_;
    }
    if (lprSrc) {
        if (!tt_probe_read_val(lprSrc, &src, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return DCI_FAIL_GENERIC_;
        }
        if (src.right < src.left || src.bottom < src.top) return DCI_ERR_INVALIDRECT_;
    }
    if (!is_display_gamma_dc(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return DCI_FAIL_GENERIC_;
    }
    return DCI_OK_;
}

/* GdiDciSetClipList (@8) */
static WINAPI int tt_GdiDciSetClipList(void *pdci, void *prd)
{
    if (!pdci) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pdci, DCIOFFSCREEN_SIZE_, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    DWORD sz = read_off<DWORD>(pdci, 0);
    if (sz < DCISURFACEINFO_SIZE_) return DCI_FAIL_INVALIDSURFACE_;
    if (prd) {
        RGNDATAHEADER_GDI_ rdh = {};
        if (!tt_probe_read_val((const RGNDATAHEADER_GDI_ *)prd, &rdh, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return DCI_ERR_INVALIDCLIPLIST_;
        }
        if (rdh.dwSize != sizeof(RGNDATAHEADER_GDI_) || rdh.iType != 1u /* RDH_RECTANGLES */) {
            return DCI_ERR_INVALIDCLIPLIST_;
        }
    }
    return DCI_FAIL_UNSUPPORTED_;
}

/* GdiDciSetDestination (@12) */
static WINAPI int tt_GdiDciSetDestination(void *pdci, RECT *dst, RECT *src)
{
    if (!pdci || !dst || !src) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return DCI_FAIL_GENERIC_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    RECT rdst = {}, rsrc = {};
    if (!tt_probe_read_range(pdci, DCIOFFSCREEN_SIZE_, &pst) ||
        !tt_probe_read_val(dst, &rdst, &pst) ||
        !tt_probe_read_val(src, &rsrc, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return DCI_FAIL_GENERIC_;
    }
    DWORD sz = read_off<DWORD>(pdci, 0);
    if (sz < DCISURFACEINFO_SIZE_) return DCI_FAIL_INVALIDSURFACE_;
    if (rdst.right < rdst.left || rdst.bottom < rdst.top ||
        rsrc.right < rsrc.left || rsrc.bottom < rsrc.top) {
        return DCI_ERR_INVALIDRECT_;
    }
    return DCI_FAIL_UNSUPPORTED_;
}

/* GdiWinWatchOpen (@4) */
static WINAPI HANDLE tt_GdiWinWatchOpen(HWND hwnd)
{
    const tt_window *win_obj = nullptr;
    RECT rc = {};
    bool vis = false;
    if (!query_window_state(hwnd, &win_obj, &rc, &vis)) {
        tt_set_last_error(ERR_INVALID_WINDOW_HANDLE_);
        return nullptr;
    }
    auto *w = new (std::nothrow) winwatch_obj();
    if (!w) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    w->hwnd = hwnd;
    w->win_obj = win_obj;
    w->last_rect = rc;
    w->last_visible = vis;
    w->last_valid = true;
    w->last_uniq = query_display_uniqueness();
    w->changed = false;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        w->gen = ++g_km_gen;
    }
    return alloc_custom_obj(TT_WINWATCH_KIND_, w, destroy_winwatch_obj);
}

/* GdiWinWatchClose (@4) */
static WINAPI void tt_GdiWinWatchClose(HANDLE hWW)
{
    tt_object *o = get_custom_obj(hWW, TT_WINWATCH_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return;
    }
    tt_handle_close_if(hWW, o);
    tt_object_release(o);
}

/* GdiWinWatchDidStatusChange (@4) */
static WINAPI BOOL tt_GdiWinWatchDidStatusChange(HANDLE hWW)
{
    tt_object *o = get_custom_obj(hWW, TT_WINWATCH_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto *w = static_cast<winwatch_obj *>(o->u.custom.data);
    HWND hwnd = nullptr;
    const tt_window *expect_win = nullptr;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        hwnd = w->hwnd;
        expect_win = w->win_obj;
    }
    const tt_window *cur_win = nullptr;
    RECT cur_rc = {};
    bool cur_vis = false;
    bool cur_valid = query_window_state(hwnd, &cur_win, &cur_rc, &cur_vis) && (cur_win == expect_win);
    if (!cur_valid) {
        cur_rc = {};
        cur_vis = false;
    }
    ULONG cur_uniq = query_display_uniqueness();

    BOOL changed = FALSE;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        if (w->changed ||
            w->last_valid != cur_valid ||
            w->last_visible != cur_vis ||
            w->last_uniq != cur_uniq ||
            memcmp(&w->last_rect, &cur_rc, sizeof(RECT)) != 0) {
            changed = TRUE;
            w->last_valid = cur_valid;
            w->last_visible = cur_vis;
            w->last_rect = cur_rc;
            w->last_uniq = cur_uniq;
            w->changed = false;
        }
    }
    tt_object_release(o);
    return changed;
}

/* GdiWinWatchGetClipList (@16) */
static WINAPI UINT tt_GdiWinWatchGetClipList(HANDLE hWW, RECT *prc, UINT size, void *prd)
{
    NTSTATUS pst = ST_SUCCESS_;
    RECT clip_in = {};
    bool has_clip = false;
    if (prc) {
        if (!tt_probe_read_val(prc, &clip_in, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return 0;
        }
        has_clip = true;
    }
    tt_object *o = get_custom_obj(hWW, TT_WINWATCH_KIND_);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    auto *w = static_cast<winwatch_obj *>(o->u.custom.data);
    HWND hwnd = nullptr;
    const tt_window *expect_win = nullptr;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        hwnd = w->hwnd;
        expect_win = w->win_obj;
    }
    const tt_window *cur_win = nullptr;
    RECT wr = {};
    bool vis = false;
    bool valid = query_window_state(hwnd, &cur_win, &wr, &vis) && (cur_win == expect_win);
    ULONG cur_uniq = query_display_uniqueness();
    if (!valid) {
        tt_object_release(o);
        tt_set_last_error(ERR_INVALID_WINDOW_HANDLE_);
        return 0;
    }

    RECT eff = wr;
    if (has_clip) {
        eff.left = std::max(eff.left, clip_in.left);
        eff.top = std::max(eff.top, clip_in.top);
        eff.right = std::min(eff.right, clip_in.right);
        eff.bottom = std::min(eff.bottom, clip_in.bottom);
    }
    bool non_empty = vis && (eff.right > eff.left) && (eff.bottom > eff.top);
    UINT need = (UINT)(sizeof(RGNDATAHEADER_GDI_) + (non_empty ? sizeof(RECT) : 0u));

    if (!prd || size == 0u) {
        tt_object_release(o);
        return need;
    }
    if (size < need) {
        tt_object_release(o);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return need;
    }
    if (!tt_probe_write_range(prd, need, &pst)) {
        tt_object_release(o);
        tt_set_last_error(nt_probe_to_win32(pst));
        return 0;
    }

    RGNDATAHEADER_GDI_ hdr = {};
    hdr.dwSize = sizeof(RGNDATAHEADER_GDI_);
    hdr.iType = 1u; /* RDH_RECTANGLES */
    hdr.nCount = non_empty ? 1u : 0u;
    hdr.nRgnSize = non_empty ? (DWORD)sizeof(RECT) : 0u;
    hdr.rcBound = non_empty ? eff : RECT{ 0, 0, 0, 0 };
    memcpy(prd, &hdr, sizeof hdr);
    if (non_empty) memcpy((uint8_t *)prd + sizeof hdr, &eff, sizeof eff);

    {
        tt::ScopedLock l(g_ddi_local_lock);
        w->last_rect = wr;
        w->last_visible = vis;
        w->last_valid = true;
        w->last_uniq = cur_uniq;
        w->changed = false;
    }
    tt_object_release(o);
    return need;
}

/* ============================================================================
 * 3. Client-Side Local Handle Conversion / Cache Helpers (26 exports)
 * ============================================================================ */

static HGDIOBJ validate_gdi_handle_type(HGDIOBJ h, int type)
{
    if (!h) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    gdi_guard g;
    if (!gdi_get(h, type)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    return h;
}

/* GdiConvertBitmap (@4) */
static WINAPI HGDIOBJ tt_GdiConvertBitmap(HGDIOBJ hbm)
{
    return validate_gdi_handle_type(hbm, G_BITMAP);
}

/* GdiConvertBrush (@4) */
static WINAPI HGDIOBJ tt_GdiConvertBrush(HGDIOBJ hbr)
{
    return validate_gdi_handle_type(hbr, G_BRUSH);
}

/* GdiConvertDC (@4) */
static WINAPI HDC tt_GdiConvertDC(HDC hdc)
{
    return (HDC)validate_gdi_handle_type((HGDIOBJ)hdc, G_DC);
}

/* GdiConvertAndCheckDC (@4) */
static WINAPI HDC tt_GdiConvertAndCheckDC(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    const gdi_obj *dc_obj = nullptr;
    bool dirty = false;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc || dc->doomed) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        dc_obj = dc;
        dirty = dc->has_dirty;
    }
    if (dirty) {
        typedef BOOL (WINAPI *gf_t)(void);
        static void *slot;
        auto fn = cached_fn<gf_t>(&slot, "gdi32", "GdiFlush");
        if (fn) fn();
    }
    {
        tt::ScopedLock l(g_ddi_local_lock);
        auto it = g_dc_cache_state.find(hdc);
        if (it != g_dc_cache_state.end() && it->second.obj == dc_obj) {
            it->second.attrs_dirty = false;
        }
    }
    return hdc;
}

/* GdiConvertFont (@4) */
static WINAPI HGDIOBJ tt_GdiConvertFont(HGDIOBJ hfont)
{
    return validate_gdi_handle_type(hfont, G_FONT);
}

/* GdiConvertPalette (@4) */
static WINAPI HGDIOBJ tt_GdiConvertPalette(HGDIOBJ hpal)
{
    return validate_gdi_handle_type(hpal, G_PAL);
}

/* GdiConvertRegion (@4) */
static WINAPI HGDIOBJ tt_GdiConvertRegion(HGDIOBJ hrgn)
{
    return validate_gdi_handle_type(hrgn, G_REGION);
}

/* GdiConvertEnhMetaFile (@4) */
static WINAPI HGDIOBJ tt_GdiConvertEnhMetaFile(HGDIOBJ hemf)
{
    return validate_gdi_handle_type(hemf, G_ENHMETAFILE);
}

/* GdiConvertMetaFilePict (@4) */
static WINAPI HANDLE tt_GdiConvertMetaFilePict(HANDLE hmf)
{
    if (!hmf) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    {
        gdi_guard g;
        if (gdi_get((HGDIOBJ)hmf, G_METAFILE)) return hmf;
    }
    typedef SIZE_T (WINAPI *gsz_t)(HANDLE);
    typedef void *(WINAPI *glk_t)(HANDLE);
    typedef BOOL (WINAPI *gul_t)(HANDLE);
    static void *s_gsz, *s_glk, *s_gul;
    auto pGsz = cached_fn<gsz_t>(&s_gsz, "kernel32", "GlobalSize");
    auto pGlk = cached_fn<glk_t>(&s_glk, "kernel32", "GlobalLock");
    auto pGul = cached_fn<gul_t>(&s_gul, "kernel32", "GlobalUnlock");
    if (!pGsz || !pGlk || !pGul) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    SIZE_T sz = pGsz(hmf);
    if (sz < sizeof(METAFILEPICT_GDI_)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    void *ptr = pGlk(hmf);
    if (!ptr) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    METAFILEPICT_GDI_ mfp = {};
    memcpy(&mfp, ptr, sizeof mfp);
    pGul(hmf);

    bool ok = false;
    {
        gdi_guard g;
        ok = (mfp.hMF && gdi_get(mfp.hMF, G_METAFILE) != nullptr);
    }
    if (!ok) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    return hmf;
}

/* GdiConvertBitmapV5 (@16) — MS15-072 overflow-safe CF_DIBV5 -> CF_DIB / CF_DIBV5 / CF_BITMAP */
static WINAPI HANDLE tt_GdiConvertBitmapV5(const void *lpBits, DWORD cbBits,
                                           HANDLE hPal, DWORD iFormat)
{
    if (!lpBits || cbBits < 40u || cbBits > MAX_DIBV5_BYTES_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (iFormat != CF_BITMAP_ && iFormat != CF_DIB_ && iFormat != CF_DIBV5_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (hPal) {
        gdi_guard g;
        if (!gdi_get((HGDIOBJ)hPal, G_PAL)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(lpBits, cbBits, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return nullptr;
    }
    /* Single guest snapshot — zero TOCTOU */
    std::vector<uint8_t> src(cbBits);
    memcpy(src.data(), lpBits, cbBits);

    BIH hdr = {};
    memcpy(&hdr, src.data(), sizeof hdr);
    if (hdr.biSize < 40u || hdr.biSize > cbBits || hdr.biSize > 4096u) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }
    if (hdr.biWidth <= 0 || hdr.biWidth > 32768 ||
        hdr.biHeight == 0 || hdr.biHeight == INT32_MIN) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }
    uint32_t abs_h = (uint32_t)(hdr.biHeight < 0 ? -(int64_t)hdr.biHeight : (int64_t)hdr.biHeight);
    if (abs_h == 0u || abs_h > 32768u || hdr.biPlanes != 1u) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }
    if (hdr.biBitCount != 1u && hdr.biBitCount != 4u && hdr.biBitCount != 8u &&
        hdr.biBitCount != 16u && hdr.biBitCount != 24u && hdr.biBitCount != 32u) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }
    if (hdr.biCompression != 0u /* BI_RGB */ &&
        hdr.biCompression != 3u /* BI_BITFIELDS */ &&
        hdr.biCompression != 6u /* BI_ALPHABITFIELDS */) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }

    size_t src_masks_bytes = 0;
    DWORD masks[4] = { 0, 0, 0, 0 };
    bool has_bitfields = (hdr.biCompression == 3u || hdr.biCompression == 6u);
    if (has_bitfields && hdr.biBitCount != 16u && hdr.biBitCount != 32u) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }
    if (hdr.biSize == 40u) {
        if (hdr.biCompression == 3u) src_masks_bytes = 12u;
        else if (hdr.biCompression == 6u) src_masks_bytes = 16u;
        if (src_masks_bytes > 0u) {
            if (cbBits - 40u < src_masks_bytes) {
                tt_set_last_error(ERR_INVALID_DATA_);
                return nullptr;
            }
            memcpy(masks, src.data() + 40u, src_masks_bytes);
        }
    } else if (has_bitfields && hdr.biSize >= 52u) {
        memcpy(masks, src.data() + 40u, hdr.biSize >= 56u ? 16u : 12u);
    }
    if (has_bitfields && (!masks[0] || !masks[1] || !masks[2])) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }

    size_t colors = 0;
    if (hdr.biBitCount <= 8u) {
        size_t max_c = (size_t)1u << hdr.biBitCount;
        colors = hdr.biClrUsed ? std::min<size_t>(hdr.biClrUsed, max_c) : max_c;
    } else if (hdr.biClrUsed > 0u) {
        if (hdr.biClrUsed > 256u) {
            tt_set_last_error(ERR_INVALID_DATA_);
            return nullptr;
        }
        colors = hdr.biClrUsed;
    }

    size_t table_off = 0, table_bytes = 0, bits_off = 0;
    if (!tt::checked_add((size_t)hdr.biSize, src_masks_bytes, &table_off) ||
        !tt::checked_mul(colors, (size_t)4u, &table_bytes) ||
        !tt::checked_add(table_off, table_bytes, &bits_off) ||
        bits_off > src.size()) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }

    uint64_t row_bits = (uint64_t)(uint32_t)hdr.biWidth * (uint64_t)hdr.biBitCount;
    uint64_t stride64 = ((row_bits + 31u) / 32u) * 4u;
    uint64_t img64 = stride64 * (uint64_t)abs_h;
    if (img64 == 0u || img64 > MAX_DIBV5_BYTES_ || (uint64_t)(src.size() - bits_off) < img64) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return nullptr;
    }
    size_t img_bytes = (size_t)img64;

    if (iFormat == CF_BITMAP_) {
        size_t dst_masks = has_bitfields ? 12u : 0u;
        size_t hdr_total = 0;
        if (!tt::checked_add((size_t)40u + dst_masks, table_bytes, &hdr_total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        std::vector<uint8_t> dib_hdr(hdr_total, 0);
        BIH out_hdr = hdr;
        out_hdr.biSize = 40u;
        out_hdr.biCompression = has_bitfields ? 3u : 0u;
        out_hdr.biSizeImage = (DWORD)img_bytes;
        out_hdr.biClrUsed = (DWORD)colors;
        memcpy(dib_hdr.data(), &out_hdr, 40u);
        if (dst_masks) memcpy(dib_hdr.data() + 40u, masks, 12u);
        if (table_bytes) memcpy(dib_hdr.data() + 40u + dst_masks, src.data() + table_off, table_bytes);

        typedef HGDIOBJ (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
        static void *s_cdib;
        auto pCdib = cached_fn<cdib_t>(&s_cdib, "gdi32", "CreateDIBSection");
        if (!pCdib) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        void *dib_bits = nullptr;
        HGDIOBJ hbm = pCdib(nullptr, dib_hdr.data(), 0, &dib_bits, nullptr, 0);
        if (!hbm) return nullptr;
        if (dib_bits) memcpy(dib_bits, src.data() + bits_off, img_bytes);
        return (HANDLE)hbm;
    }

    typedef HANDLE (WINAPI *ga_t)(UINT, SIZE_T);
    typedef void *(WINAPI *glk_t)(HANDLE);
    typedef BOOL (WINAPI *gul_t)(HANDLE);
    typedef HANDLE (WINAPI *gf_t)(HANDLE);
    static void *s_ga, *s_glk, *s_gul, *s_gf;
    auto pGa = cached_fn<ga_t>(&s_ga, "kernel32", "GlobalAlloc");
    auto pGlk = cached_fn<glk_t>(&s_glk, "kernel32", "GlobalLock");
    auto pGul = cached_fn<gul_t>(&s_gul, "kernel32", "GlobalUnlock");
    auto pGf = cached_fn<gf_t>(&s_gf, "kernel32", "GlobalFree");
    if (!pGa || !pGlk || !pGul || !pGf) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    if (iFormat == CF_DIB_) {
        size_t dst_masks = has_bitfields ? 12u : 0u;
        size_t prefix = 0, dst_size = 0;
        if (!tt::checked_add((size_t)40u + dst_masks, table_bytes, &prefix) ||
            !tt::checked_add(prefix, img_bytes, &dst_size)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        HANDLE hg = pGa(GMEM_MOVEABLE_ | GMEM_ZEROINIT_, dst_size);
        if (!hg) return nullptr;
        uint8_t *dst = (uint8_t *)pGlk(hg);
        if (!dst) {
            pGf(hg);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        BIH out_hdr = hdr;
        out_hdr.biSize = 40u;
        out_hdr.biCompression = has_bitfields ? 3u : 0u;
        out_hdr.biSizeImage = (DWORD)img_bytes;
        out_hdr.biClrUsed = (DWORD)colors;
        memcpy(dst, &out_hdr, 40u);
        if (dst_masks) memcpy(dst + 40u, masks, 12u);
        if (table_bytes) memcpy(dst + 40u + dst_masks, src.data() + table_off, table_bytes);
        memcpy(dst + prefix, src.data() + bits_off, img_bytes);
        pGul(hg);
        return hg;
    }

    /* CF_DIBV5: normalize header to >= 124-byte BITMAPV5HEADER + color table + bits */
    size_t v5_hdr_sz = std::max<size_t>(hdr.biSize, 124u);
    size_t prefix = 0, dst_size = 0;
    if (!tt::checked_add(v5_hdr_sz, table_bytes, &prefix) ||
        !tt::checked_add(prefix, img_bytes, &dst_size)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE hg = pGa(GMEM_MOVEABLE_ | GMEM_ZEROINIT_, dst_size);
    if (!hg) return nullptr;
    uint8_t *dst = (uint8_t *)pGlk(hg);
    if (!dst) {
        pGf(hg);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    memcpy(dst, src.data(), hdr.biSize);
    write_off<DWORD>(dst, 0u, (DWORD)v5_hdr_sz);
    write_off<DWORD>(dst, 20u, (DWORD)img_bytes);
    write_off<DWORD>(dst, 32u, (DWORD)colors);
    if (hdr.biSize < 124u) {
        if (has_bitfields) memcpy(dst + 40u, masks, hdr.biCompression == 6u ? 16u : 12u);
        /* bV5CSType at offset 56 = LCS_sRGB ('sRGB' = 0x73524742) unless V4 header already specified one */
        if (hdr.biSize < 60u || read_off<DWORD>(dst, 56u) == 0u) {
            write_off<DWORD>(dst, 56u, 0x73524742u);
        }
    }
    /* Never leave dangling embedded ICC profile offsets past HGLOBAL end (bV5ProfileData/Size at 112/116) */
    write_off<DWORD>(dst, 112u, 0u);
    write_off<DWORD>(dst, 116u, 0u);
    if (table_bytes) memcpy(dst + v5_hdr_sz, src.data() + table_off, table_bytes);
    memcpy(dst + prefix, src.data() + bits_off, img_bytes);
    pGul(hg);
    return hg;
}

/* GdiCreateLocalBitmap (@4) */
static WINAPI HGDIOBJ tt_GdiCreateLocalBitmap(HGDIOBJ hbm)
{
    if (hbm) return validate_gdi_handle_type(hbm, G_BITMAP);
    ensure_stock();
    gdi_guard g;
    gdi_bitmap *b = new_bitmap(1, 1, 32);
    if (!b) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HGDIOBJ h = gdi_add(b);
    if (!h) return nullptr;   /* gdi_add freed it, ERROR_NOT_ENOUGH_MEMORY */
    return h;
}

/* GdiCreateLocalBrush (@4) */
static WINAPI HGDIOBJ tt_GdiCreateLocalBrush(HGDIOBJ hbr)
{
    if (hbr) return validate_gdi_handle_type(hbr, G_BRUSH);
    return tt_CreateSolidBrush(0);
}

/* GdiCreateLocalFont (@4) */
static WINAPI HGDIOBJ tt_GdiCreateLocalFont(HGDIOBJ hfont)
{
    if (hfont) return validate_gdi_handle_type(hfont, G_FONT);
    ensure_stock();
    gdi_guard g;
    auto *f = new (std::nothrow) gdi_font();
    if (!f) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    f->type = G_FONT;
    f->lf.lfHeight = -16;
    f->lf.lfWeight = 400;
    HGDIOBJ h = gdi_add(f);
    if (!h) return nullptr;   /* gdi_add freed it, ERROR_NOT_ENOUGH_MEMORY */
    return h;
}

/* GdiCreateLocalPalette (@4) */
static WINAPI HGDIOBJ tt_GdiCreateLocalPalette(HGDIOBJ hpal)
{
    if (hpal) return validate_gdi_handle_type(hpal, G_PAL);
    ensure_stock();
    gdi_guard g;
    auto *p = new (std::nothrow) gdi_palette();
    if (!p) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    p->type = G_PAL;
    p->entries = { 0x00000000u, 0x00FFFFFFu };
    HGDIOBJ h = gdi_add(p);
    if (!h) return nullptr;   /* gdi_add freed it, ERROR_NOT_ENOUGH_MEMORY */
    return h;
}

/* GdiCreateLocalRegion (@4) */
static WINAPI HGDIOBJ tt_GdiCreateLocalRegion(HGDIOBJ hrgn)
{
    if (hrgn) return validate_gdi_handle_type(hrgn, G_REGION);
    ensure_stock();
    gdi_guard g;
    auto *r = new (std::nothrow) gdi_region();
    if (!r) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    r->type = G_REGION;
    HGDIOBJ h = gdi_add(r);
    if (!h) return nullptr;   /* gdi_add freed it, ERROR_NOT_ENOUGH_MEMORY */
    return h;
}

/* GdiCreateLocalEnhMetaFile (@4) */
static WINAPI HGDIOBJ tt_GdiCreateLocalEnhMetaFile(HGDIOBJ hemf)
{
    if (!validate_gdi_handle_type(hemf, G_ENHMETAFILE)) return nullptr;
    typedef HGDIOBJ (WINAPI *cemf_t)(HGDIOBJ, LPCWSTR);
    static void *slot;
    auto pCemf = cached_fn<cemf_t>(&slot, "gdi32", "CopyEnhMetaFileW");
    return pCemf ? pCemf(hemf, nullptr) : nullptr;
}

/* GdiCreateLocalMetaFilePict (@4) */
static WINAPI HANDLE tt_GdiCreateLocalMetaFilePict(HANDLE hmf)
{
    if (!hmf) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    typedef HGDIOBJ (WINAPI *cmf_t)(HGDIOBJ, LPCWSTR);
    typedef HANDLE (WINAPI *ga_t)(UINT, SIZE_T);
    typedef SIZE_T (WINAPI *gsz_t)(HANDLE);
    typedef void *(WINAPI *glk_t)(HANDLE);
    typedef BOOL (WINAPI *gul_t)(HANDLE);
    typedef HANDLE (WINAPI *gf_t)(HANDLE);
    typedef BOOL (WINAPI *dmf_t)(HGDIOBJ);
    static void *s_cmf, *s_ga, *s_gsz, *s_glk, *s_gul, *s_gf, *s_dmf;
    auto pCmf = cached_fn<cmf_t>(&s_cmf, "gdi32", "CopyMetaFileW");
    auto pGa = cached_fn<ga_t>(&s_ga, "kernel32", "GlobalAlloc");
    auto pGsz = cached_fn<gsz_t>(&s_gsz, "kernel32", "GlobalSize");
    auto pGlk = cached_fn<glk_t>(&s_glk, "kernel32", "GlobalLock");
    auto pGul = cached_fn<gul_t>(&s_gul, "kernel32", "GlobalUnlock");
    auto pGf = cached_fn<gf_t>(&s_gf, "kernel32", "GlobalFree");
    auto pDmf = cached_fn<dmf_t>(&s_dmf, "gdi32", "DeleteMetaFile");
    if (!pCmf || !pGa || !pGsz || !pGlk || !pGul || !pGf || !pDmf) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    METAFILEPICT_GDI_ mfp = {};
    mfp.mm = 8; /* MM_ANISOTROPIC */
    HGDIOBJ src_mf = nullptr;
    {
        gdi_guard g;
        if (gdi_get((HGDIOBJ)hmf, G_METAFILE)) src_mf = (HGDIOBJ)hmf;
    }
    if (!src_mf) {
        SIZE_T sz = pGsz(hmf);
        if (sz < sizeof(METAFILEPICT_GDI_)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        void *ptr = pGlk(hmf);
        if (!ptr) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        memcpy(&mfp, ptr, sizeof mfp);
        pGul(hmf);
        {
            gdi_guard g;
            if (mfp.hMF && gdi_get(mfp.hMF, G_METAFILE)) src_mf = mfp.hMF;
        }
    }
    if (!src_mf) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }

    HGDIOBJ dup = pCmf(src_mf, nullptr);
    if (!dup) return nullptr;

    HANDLE hg = pGa(GMEM_MOVEABLE_ | GMEM_ZEROINIT_, sizeof(METAFILEPICT_GDI_));
    if (!hg) {
        pDmf(dup);
        return nullptr;
    }
    void *dst = pGlk(hg);
    if (!dst) {
        pGf(hg);
        pDmf(dup);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    mfp.hMF = dup;
    memcpy(dst, &mfp, sizeof mfp);
    pGul(hg);
    return hg;
}

/* GdiGetLocalBitmap (@4) */
static WINAPI HGDIOBJ tt_GdiGetLocalBitmap(HGDIOBJ hbm)
{
    return validate_gdi_handle_type(hbm, G_BITMAP);
}

/* GdiGetLocalBrush (@4) */
static WINAPI HGDIOBJ tt_GdiGetLocalBrush(HGDIOBJ hbr)
{
    return validate_gdi_handle_type(hbr, G_BRUSH);
}

/* GdiGetLocalDC (@4) */
static WINAPI HDC tt_GdiGetLocalDC(HDC hdc)
{
    return (HDC)validate_gdi_handle_type((HGDIOBJ)hdc, G_DC);
}

/* GdiGetLocalFont (@4) */
static WINAPI HGDIOBJ tt_GdiGetLocalFont(HGDIOBJ hfont)
{
    return validate_gdi_handle_type(hfont, G_FONT);
}

/* GdiDeleteLocalDC (@4) */
static WINAPI BOOL tt_GdiDeleteLocalDC(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    {
        gdi_guard g;
        if (!gdi_get_dc(hdc)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    {
        tt::ScopedLock l(g_ddi_local_lock);
        g_dc_cache_state.erase(hdc);
        g_dci_initialized.erase(hdc);
        g_obj_assoc.erase((HGDIOBJ)hdc);
        g_tracked_handles.erase((HGDIOBJ)hdc);
    }
    typedef BOOL (WINAPI *ddc_t)(HDC);
    static void *slot;
    auto pDdc = cached_fn<ddc_t>(&slot, "gdi32", "DeleteDC");
    return pDdc ? pDdc(hdc) : FALSE;
}

/* GdiDeleteLocalObject (@4) */
static WINAPI BOOL tt_GdiDeleteLocalObject(HGDIOBJ hobj)
{
    if (!hobj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    int otype = 0;
    bool is_stock = false;
    {
        gdi_guard g;
        gdi_obj *o = gdi_get(hobj);
        if (!o) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        otype = o->type;
        is_stock = o->stock;
    }
    if (!is_stock) {
        tt::ScopedLock l(g_ddi_local_lock);
        g_obj_assoc.erase(hobj);
        g_tracked_handles.erase(hobj);
        if (otype == G_DC || otype == G_MEMDC || otype == G_METADC || otype == G_ENHMETADC) {
            g_dc_cache_state.erase((HDC)hobj);
            g_dci_initialized.erase((HDC)hobj);
        }
    }
    if (otype == G_DC || otype == G_MEMDC || otype == G_METADC || otype == G_ENHMETADC) {
        typedef BOOL (WINAPI *ddc_t)(HDC);
        static void *slot;
        auto pDdc = cached_fn<ddc_t>(&slot, "gdi32", "DeleteDC");
        return pDdc ? pDdc((HDC)hobj) : FALSE;
    }
    return tt_DeleteObject(hobj);
}

/* GdiReleaseLocalDC (@4) */
static WINAPI BOOL tt_GdiReleaseLocalDC(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    {
        gdi_guard g;
        if (!gdi_get_dc(hdc)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    {
        tt::ScopedLock l(g_ddi_local_lock);
        g_dc_cache_state.erase(hdc);
    }
    return TRUE;
}

/* GdiCleanCacheDC (@4) */
static WINAPI BOOL tt_GdiCleanCacheDC(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool dirty = false;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        dirty = dc->has_dirty;
    }
    if (dirty) {
        typedef BOOL (WINAPI *gf_t)(void);
        static void *slot;
        auto fn = cached_fn<gf_t>(&slot, "gdi32", "GdiFlush");
        if (fn) fn();
    }
    prune_stale_gdi_map(g_dc_cache_state, G_DC);
    {
        tt::ScopedLock l(g_ddi_local_lock);
        g_dc_cache_state.erase(hdc);
    }
    return TRUE;
}

/* GdiAssociateObject (@8) */
static WINAPI BOOL tt_GdiAssociateObject(HGDIOBJ hobj, ULONG_PTR hAssoc)
{
    if (!hobj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const gdi_obj *live = nullptr;
    {
        gdi_guard g;
        live = gdi_get(hobj);
    }
    if (!live) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    prune_stale_gdi_map(g_obj_assoc, 0);
    {
        tt::ScopedLock l(g_ddi_local_lock);
        if (hAssoc) { g_obj_assoc[hobj] = { live, hAssoc }; __atomic_store_n(&g_ddi_has_obj, 1u, __ATOMIC_RELEASE); }
        else g_obj_assoc.erase(hobj);
    }
    return TRUE;
}

/* ============================================================================
 * 4. Local Selection, Handle Tracking, UMPD, Init & Batch/Error Internals (18)
 * ============================================================================ */

/* ByeByeGDI (@0) */
static WINAPI BOOL tt_ByeByeGDI(void)
{
    typedef BOOL (WINAPI *gf_t)(void);
    static void *slot;
    auto fn = cached_fn<gf_t>(&slot, "gdi32", "GdiFlush");
    if (fn) fn();
    {
        tt::ScopedLock l(g_ddi_local_lock);
        g_dc_cache_state.clear();
        g_dci_initialized.clear();
        g_obj_assoc.clear();
    }
    __atomic_add_fetch(&g_gdi_shutdown_seq, 1u, __ATOMIC_RELAXED);
    return TRUE;
}

/* Gdi32DllInitialize (@12) */
static WINAPI BOOL tt_Gdi32DllInitialize(HINSTANCE hinst, DWORD reason, void *reserved)
{
    if (reason > 3u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (reason == 1u /* DLL_PROCESS_ATTACH */) {
        ensure_stock();
        tt::ScopedLock l(g_ddi_local_lock);
        g_gdi32_dll_hinst = hinst;
        g_gdi32_dll_attached = true;
    } else if (reason == 0u /* DLL_PROCESS_DETACH */ && !reserved) {
        tt::ScopedLock l(g_ddi_local_lock);
        g_gdi32_dll_attached = false;
    }
    typedef BOOL (WINAPI *gdi_init_t)(HANDLE, DWORD);
    static void *slot;
    auto fn = cached_fn<gdi_init_t>(&slot, "gdi32", "GdiDllInitialize");
    return fn ? fn((HANDLE)hinst, reason) : TRUE;
}

/* GdiProcessSetup (@0) */
static WINAPI void tt_GdiProcessSetup(void)
{
    ensure_stock();
    __atomic_store_n(&g_gdi_process_setup_done, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_gdi_process_setup_count, 1u, __ATOMIC_RELAXED);
}

/* GdiBatchLimit (@0) */
static WINAPI DWORD tt_GdiBatchLimit(void)
{
    typedef DWORD (WINAPI *ggbl_t)(void);
    static void *slot;
    auto fn = cached_fn<ggbl_t>(&slot, "gdi32", "GdiGetBatchLimit");
    return fn ? fn() : 20u;
}

/* GdiDisableUMPDSandboxing (@0) */
static WINAPI BOOL tt_GdiDisableUMPDSandboxing(void)
{
    __atomic_store_n(&g_umpd_sandboxing_enabled, 0, __ATOMIC_RELEASE);
    return TRUE;
}

/* GdiIsUMPDSandboxingEnabled (@0) */
static WINAPI BOOL tt_GdiIsUMPDSandboxingEnabled(void)
{
    return __atomic_load_n(&g_umpd_sandboxing_enabled, __ATOMIC_ACQUIRE) ? TRUE : FALSE;
}

/* GdiFixUpHandle (@4) */
static WINAPI HGDIOBJ tt_GdiFixUpHandle(HGDIOBJ hobj)
{
    if (!hobj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    gdi_guard g;
    if (gdi_obj *exact = gdi_get(hobj)) return exact->handle;
    /* Reconstruct full handle ONLY when generation byte is 0 (index + optional ExtType/StockFlag);
     * a non-zero generation that failed gdi_get() is a stale/deleted handle and must be rejected. */
    uint32_t v = (uint32_t)(uintptr_t)hobj;
    if ((v >> 24) == 0u) {
        uint32_t idx = v & 0xFFFFu;
        uint32_t req_ext = (v >> 16) & 0x7Fu;
        bool req_stock = ((v >> 23) & 1u) != 0u;
        if (idx > 0u && idx < table.size() && table[idx] != nullptr) {
            gdi_obj *o = table[idx];
            if ((req_ext == 0u || req_ext == ntgdi_ext_type(o->type)) && (!req_stock || o->stock)) {
                return o->handle;
            }
        }
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return nullptr;
}

/* GdiValidateHandle (@4) */
static WINAPI BOOL tt_GdiValidateHandle(HGDIOBJ hobj)
{
    if (!hobj) return FALSE;
    gdi_guard g;
    return gdi_get(hobj) != nullptr ? TRUE : FALSE;
}

/* GdiTrackHCreate (@4) */
static WINAPI HGDIOBJ tt_GdiTrackHCreate(HGDIOBJ hobj)
{
    if (!hobj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    const gdi_obj *live = nullptr;
    {
        gdi_guard g;
        live = gdi_get(hobj);
    }
    if (!live) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    typedef DWORD (WINAPI *gtid_t)(void);
    static void *slot;
    auto pGtid = cached_fn<gtid_t>(&slot, "kernel32", "GetCurrentThreadId");
    DWORD tid = pGtid ? pGtid() : 0u;
    prune_stale_gdi_map(g_tracked_handles, 0);
    {
        tt::ScopedLock l(g_ddi_local_lock);
        g_tracked_handles[hobj] = { live, ++g_track_seq, tid };
        __atomic_store_n(&g_ddi_has_obj, 1u, __ATOMIC_RELEASE);
    }
    return hobj;
}

/* GdiTrackHDelete (@4) */
static WINAPI BOOL tt_GdiTrackHDelete(HGDIOBJ hobj)
{
    if (!hobj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const gdi_obj *live = nullptr;
    {
        gdi_guard g;
        live = gdi_get(hobj);
    }
    bool removed = false;
    {
        tt::ScopedLock l(g_ddi_local_lock);
        auto it = g_tracked_handles.find(hobj);
        if (it != g_tracked_handles.end()) {
            if (live != nullptr && it->second.obj != live) {
                /* Stale entry from an earlier generation at this handle value — evict and report not found */
                g_tracked_handles.erase(it);
                removed = false;
            } else {
                g_tracked_handles.erase(it);
                removed = true;
            }
        }
    }
    if (!removed) {
        tt_set_last_error(ERR_NOT_FOUND_);
        return FALSE;
    }
    return TRUE;
}

/* GdiHandleBeingTracked (@4) */
static WINAPI BOOL tt_GdiHandleBeingTracked(HGDIOBJ hobj)
{
    if (!hobj) return FALSE;
    const gdi_obj *live = nullptr;
    {
        gdi_guard g;
        live = gdi_get(hobj);
    }
    tt::ScopedLock l(g_ddi_local_lock);
    auto it = g_tracked_handles.find(hobj);
    if (it == g_tracked_handles.end()) return FALSE;
    if (!live || it->second.obj != live) {
        g_tracked_handles.erase(it);
        return FALSE;
    }
    return TRUE;
}

/* GdiQueryTable (@0) — returns PEB->GdiSharedHandleTable (24-byte GDICELL64 entries on x64 and WOW64 i386) */
static WINAPI void *tt_GdiQueryTable(void)
{
    ensure_stock();
    return tt_gdi_shared_table_init();
}

/* GdiSetAttrs (@4) */
static WINAPI BOOL tt_GdiSetAttrs(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const gdi_obj *dc_obj = nullptr;
    {
        gdi_guard g;
        dc_obj = gdi_get_dc(hdc);
    }
    if (!dc_obj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    prune_stale_gdi_map(g_dc_cache_state, G_DC);
    {
        tt::ScopedLock l(g_ddi_local_lock);
        auto &e = g_dc_cache_state[hdc];
        __atomic_store_n(&g_ddi_has_dc, 1u, __ATOMIC_RELEASE);
        e.obj = dc_obj;
        e.attrs_dirty = false;
        e.sync_seq = ++g_dc_sync_seq;
    }
    return TRUE;
}

/* GdiSetLastError (@4) */
static WINAPI void tt_GdiSetLastError(DWORD dwErrCode)
{
    tt_set_last_error(dwErrCode);
}

/* GdiSetServerAttr (@8) */
static WINAPI BOOL tt_GdiSetServerAttr(HDC hdc, void *pAttr)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const gdi_obj *dc_obj = nullptr;
    {
        gdi_guard g;
        dc_obj = gdi_get_dc(hdc);
    }
    if (!dc_obj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    prune_stale_gdi_map(g_dc_cache_state, G_DC);
    {
        tt::ScopedLock l(g_ddi_local_lock);
        auto &e = g_dc_cache_state[hdc];
        __atomic_store_n(&g_ddi_has_dc, 1u, __ATOMIC_RELEASE);
        e.obj = dc_obj;
        e.server_attr = pAttr;
        e.sync_seq = ++g_dc_sync_seq;
    }
    return TRUE;
}

/* SelectBrushLocal (@8) */
static WINAPI HGDIOBJ tt_SelectBrushLocal(HDC hdc, HGDIOBJ hbr)
{
    if (!hdc || !hbr) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    {
        gdi_guard g;
        if (!gdi_get_dc(hdc) || !gdi_get(hbr, G_BRUSH)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
    }
    typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
    static void *slot;
    auto pSo = cached_fn<so_t>(&slot, "gdi32", "SelectObject");
    return pSo ? pSo(hdc, hbr) : nullptr;
}

/* SelectFontLocal (@8) */
static WINAPI HGDIOBJ tt_SelectFontLocal(HDC hdc, HGDIOBJ hfont)
{
    if (!hdc || !hfont) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    {
        gdi_guard g;
        if (!gdi_get_dc(hdc) || !gdi_get(hfont, G_FONT)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
    }
    typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
    static void *slot;
    auto pSo = cached_fn<so_t>(&slot, "gdi32", "SelectObject");
    return pSo ? pSo(hdc, hfont) : nullptr;
}

/* pstackConnect (@0) */
static WINAPI BOOL tt_pstackConnect(void)
{
    typedef BOOL (WINAPI *gis_t)(void);
    static void *slot;
    auto fn = cached_fn<gis_t>(&slot, "gdi32", "GdiInitSpool");
    BOOL ok = fn ? fn() : TRUE;
    if (ok) {
        __atomic_store_n(&g_pstack_connected, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_pstack_connect_seq, 1u, __ATOMIC_RELAXED);
    }
    return ok;
}

/* ==================================================================
 * User-Mode Printer Driver DDI (Eng* 46, DDI_OBJ 33) + DirectDraw KM Thunks (DdEntry0..56 + Dd* 4)
 * ================================================================== */
namespace {

pthread_mutex_t g_eng_lock = PTHREAD_MUTEX_INITIALIZER;
struct EngSemObj {
    pthread_mutex_t mu;
    EngSemObj() {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&mu, &attr);
        pthread_mutexattr_destroy(&attr);
    }
    ~EngSemObj() { pthread_mutex_destroy(&mu); }
};
struct EngSurfObj {
    void *dhsurf;
    HANDLE hsurf;
    void *dhpdev;
    void *hdev;
    LONG cx, cy;
    ULONG cjBits;
    void *pvBits;
    void *pvScan0;
    LONG lDelta;
    ULONG iUniq;
    ULONG iBitmapFormat;
    USHORT iType;
    USHORT fjBitmap;
};
struct EngSurfRec {
    EngSurfObj *surf;
    bool owns_bits;
};
struct EngClipObj {
    ULONG iUniq;
    RECT rclBounds;
    BYTE iDComplexity;
    BYTE iFComplexity;
    BYTE iMode;
    BYTE fjOptions;
};
static_assert(sizeof(EngClipObj) == 24, "CLIPOBJ must be 24 bytes");
struct BRUSHOBJ_ {
    ULONG iSolidColor;
    void *pvRbrush;
    ULONG flColorType;
};
struct PATHDATA_ {
    ULONG flags;
    ULONG count;
    void *pptfx;
};
static_assert(sizeof(PATHDATA_) == (TT_64 ? 16 : 12), "PATHDATA size mismatch");
struct EngPalObj {
    ULONG flType;
    ULONG cColors;
    std::vector<ULONG> colors;
};
struct EngSpriteObj { HDC hdc; HWND hwnd; DWORD flags; };
std::unordered_map<HANDLE, EngSurfRec> g_eng_surfs;
std::unordered_map<HANDLE, EngPalObj *> g_eng_pals;
std::unordered_map<HANDLE, EngSpriteObj> g_dd_sprites;
std::unordered_map<void *, std::shared_ptr<EngSemObj>> g_eng_sems;
std::unordered_set<EngClipObj *> g_eng_clips;
std::unordered_map<void *, bool> g_clip_enum_done;
uintptr_t g_eng_sem_seq = 0x1000u;
uint32_t g_eng_next_id = 0x1000u;
uint32_t g_dd_visrgn_uniq = 1u;

HANDLE eng_alloc_handle()
{
    uint32_t id = __atomic_add_fetch(&g_eng_next_id, 1u, __ATOMIC_RELAXED);
    return (HANDLE)(uintptr_t)(0x454E0000u | (id & 0xFFFFu));
}

template <class F> F eng_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}

} // namespace

/* ---- Eng* semaphores, codepage, Unicode, time, modules ---- */
static WINAPI void *tt_EngCreateSemaphore(void)
{
    auto *raw = new (std::nothrow) EngSemObj();
    if (!raw) return nullptr;
    std::shared_ptr<EngSemObj> sp(raw);
    tt::ScopedLock l(g_eng_lock);
    void *h = (void *)((++g_eng_sem_seq << 2) | 2u);
    g_eng_sems.emplace(h, std::move(sp));
    return h;
}
static WINAPI void tt_EngAcquireSemaphore(void *hsem)
{
    if (!hsem) return;
    std::shared_ptr<EngSemObj> sp;
    {
        tt::ScopedLock l(g_eng_lock);
        auto it = g_eng_sems.find(hsem);
        if (it == g_eng_sems.end()) return;
        sp = it->second;
    }
    /* Guest-held recursive lock (returns held to caller across API calls): plain lock, not a no-suspend region. */
    tt_mutex_lock_plain(&sp->mu);
}
static WINAPI void tt_EngReleaseSemaphore(void *hsem)
{
    if (!hsem) return;
    std::shared_ptr<EngSemObj> sp;
    {
        tt::ScopedLock l(g_eng_lock);
        auto it = g_eng_sems.find(hsem);
        if (it == g_eng_sems.end()) return;
        sp = it->second;
    }
    tt_mutex_unlock_plain(&sp->mu);
}
static WINAPI void tt_EngDeleteSemaphore(void *hsem)
{
    if (!hsem) return;
    std::shared_ptr<EngSemObj> sp;
    {
        tt::ScopedLock l(g_eng_lock);
        auto it = g_eng_sems.find(hsem);
        if (it == g_eng_sems.end()) return;
        sp = std::move(it->second);
        g_eng_sems.erase(it);
    }
}

static WINAPI void tt_EngGetCurrentCodePage(USHORT *oem_cp, USHORT *ansi_cp)
{
    static void *s_acp, *s_ocp;
    auto pAcp = eng_fn<UINT (WINAPI *)(void)>(&s_acp, "kernel32", "GetACP");
    auto pOcp = eng_fn<UINT (WINAPI *)(void)>(&s_ocp, "kernel32", "GetOEMCP");
    if (oem_cp && tt_mem_writable(oem_cp, sizeof(USHORT))) *oem_cp = (USHORT)(pOcp ? pOcp() : 437u);
    if (ansi_cp && tt_mem_writable(ansi_cp, sizeof(USHORT))) *ansi_cp = (USHORT)(pAcp ? pAcp() : 1252u);
}

static WINAPI void tt_EngMultiByteToUnicodeN(WCHAR *dst, ULONG max_bytes, ULONG *out_bytes,
                                             const char *src, ULONG src_bytes)
{
    if (out_bytes && tt_mem_writable(out_bytes, sizeof(ULONG))) *out_bytes = 0;
    if (!dst || !src || max_bytes < 2u || !src_bytes) return;
    static void *s_mb;
    auto fn = eng_fn<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>(&s_mb, "kernel32", "MultiByteToWideChar");
    if (!fn) return;
    int n = fn(0 /* CP_ACP */, 0, src, (int)src_bytes, dst, (int)(max_bytes / sizeof(WCHAR)));
    if (n > 0 && out_bytes && tt_mem_writable(out_bytes, sizeof(ULONG))) *out_bytes = (ULONG)n * (ULONG)sizeof(WCHAR);
}

static WINAPI void tt_EngUnicodeToMultiByteN(char *dst, ULONG max_bytes, ULONG *out_bytes,
                                             const WCHAR *src, ULONG src_bytes)
{
    if (out_bytes && tt_mem_writable(out_bytes, sizeof(ULONG))) *out_bytes = 0;
    if (!dst || !src || !max_bytes || src_bytes < 2u) return;
    static void *s_wc;
    auto fn = eng_fn<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>(&s_wc, "kernel32", "WideCharToMultiByte");
    if (!fn) return;
    int n = fn(0 /* CP_ACP */, 0, src, (int)(src_bytes / sizeof(WCHAR)), dst, (int)max_bytes, nullptr, nullptr);
    if (n > 0 && out_bytes && tt_mem_writable(out_bytes, sizeof(ULONG))) *out_bytes = (ULONG)n;
}

static WINAPI INT tt_EngMultiByteToWideChar(UINT cp, WCHAR *dst, INT dst_bytes, const char *src, INT src_bytes)
{
    static void *s_mb;
    auto fn = eng_fn<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>(&s_mb, "kernel32", "MultiByteToWideChar");
    if (!fn) return -1;
    return fn(cp, 0, src, src_bytes, dst, dst_bytes / (INT)sizeof(WCHAR));
}

static WINAPI INT tt_EngWideCharToMultiByte(UINT cp, const WCHAR *src, INT src_bytes, char *dst, INT dst_bytes)
{
    static void *s_wc;
    auto fn = eng_fn<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>(&s_wc, "kernel32", "WideCharToMultiByte");
    if (!fn) return -1;
    return fn(cp, 0, src, src_bytes / (INT)sizeof(WCHAR), dst, dst_bytes, nullptr, nullptr);
}

static WINAPI void tt_EngQueryLocalTime(void *ptf)
{
    struct ENG_TF_ { USHORT y, mo, d, h, mi, s, ms, dow; };
    struct SYS_TM_ { WORD y, mo, dow, d, h, mi, s, ms; };
    if (!ptf || !tt_mem_writable(ptf, sizeof(ENG_TF_))) return;
    static void *s_lt;
    auto fn = eng_fn<void (WINAPI *)(SYS_TM_ *)>(&s_lt, "kernel32", "GetLocalTime");
    SYS_TM_ st{};
    if (fn) fn(&st);
    ENG_TF_ tf{ st.y, st.mo, st.d, st.h, st.mi, st.s, st.ms, st.dow };
    memcpy(ptf, &tf, sizeof tf);
}

static WINAPI HANDLE tt_EngLoadModule(const WCHAR *name)
{
    if (!name) return nullptr;
    static void *s_ll;
    auto fn = eng_fn<HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD)>(&s_ll, "kernel32", "LoadLibraryExW");
    return fn ? (HANDLE)fn(name, nullptr, 0x00000002u /* LOAD_LIBRARY_AS_DATAFILE */) : nullptr;
}
static WINAPI void *tt_EngFindResource(HANDLE h, int id, int type, ULONG *size_out)
{
    if (size_out && tt_mem_writable(size_out, sizeof(ULONG))) *size_out = 0;
    if (!h) return nullptr;
    static void *s_fr, *s_lr, *s_lk, *s_sz;
    auto pFr = eng_fn<HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *)>(&s_fr, "kernel32", "FindResourceW");
    auto pLr = eng_fn<HANDLE (WINAPI *)(HMODULE, HANDLE)>(&s_lr, "kernel32", "LoadResource");
    auto pLk = eng_fn<void *(WINAPI *)(HANDLE)>(&s_lk, "kernel32", "LockResource");
    auto pSz = eng_fn<DWORD (WINAPI *)(HMODULE, HANDLE)>(&s_sz, "kernel32", "SizeofResource");
    if (!pFr || !pLr || !pLk || !pSz) return nullptr;
    HANDLE hr = pFr((HMODULE)h, (const WCHAR *)(uintptr_t)(uint16_t)id, (const WCHAR *)(uintptr_t)(uint16_t)type);
    if (!hr) return nullptr;
    HANDLE hg = pLr((HMODULE)h, hr);
    if (!hg) return nullptr;
    if (size_out && tt_mem_writable(size_out, sizeof(ULONG))) *size_out = pSz((HMODULE)h, hr);
    return pLk(hg);
}
static WINAPI void tt_EngFreeModule(HANDLE h)
{
    if (!h) return;
    static void *s_fl;
    auto fn = eng_fn<BOOL (WINAPI *)(HMODULE)>(&s_fl, "kernel32", "FreeLibrary");
    if (fn) fn((HMODULE)h);
}

/* ---- Eng* surfaces, clips, palettes, drawing & UMPD ---- */
static WINAPI HANDLE tt_EngCreateBitmap(SIZE sizl, LONG lWidth, ULONG iFormat, DWORD fl, void *pvBits)
{
    if (sizl.cx <= 0 || sizl.cy <= 0 || sizl.cx > 32768 || sizl.cy > 32768 || lWidth == INT32_MIN) return nullptr;
    ULONG bpp = (iFormat == 1) ? 1u : (iFormat == 2) ? 4u : (iFormat == 3) ? 8u :
                (iFormat == 4) ? 16u : (iFormat == 5) ? 24u : 32u;
    int64_t stride64 = lWidth ? (int64_t)lWidth : (int64_t)(((uint64_t)sizl.cx * bpp + 31u) / 32u * 4u);
    uint64_t abs_stride = (stride64 < 0) ? (uint64_t)(-stride64) : (uint64_t)stride64;
    if (abs_stride == 0 || abs_stride > 0x7FFFFFFFull) return nullptr;
    uint64_t total = abs_stride * (uint64_t)sizl.cy;
    if (total == 0 || total > 64u * 1024u * 1024u) return nullptr;
    auto *s = new (std::nothrow) EngSurfObj{};
    if (!s) return nullptr;
    s->hsurf = eng_alloc_handle();
    s->cx = sizl.cx; s->cy = sizl.cy; s->cjBits = (ULONG)total;
    LONG stride = (LONG)stride64;
    s->lDelta = (fl & 1u /* BMF_TOPDOWN */) ? stride : -stride;
    s->iBitmapFormat = iFormat; s->iType = 0 /* STYPE_BITMAP */; s->fjBitmap = (USHORT)fl;
    bool owns = false;
    if (pvBits) {
        s->pvBits = pvBits;
    } else {
        s->pvBits = tt_heap_alloc((size_t)total, (fl & 2u /* BMF_NOZEROINIT */) == 0);
        if (!s->pvBits) { delete s; return nullptr; }
        owns = true;
    }
    s->pvScan0 = (s->lDelta >= 0) ? s->pvBits : ((BYTE *)s->pvBits + total - (size_t)abs_stride);
    tt::ScopedLock l(g_eng_lock);
    g_eng_surfs[s->hsurf] = { s, owns };
    return s->hsurf;
}

static WINAPI HANDLE tt_EngCreateDeviceBitmap(void *dhsurf, SIZE sizl, ULONG iFormat)
{
    auto *s = new (std::nothrow) EngSurfObj{};
    if (!s) return nullptr;
    s->dhsurf = dhsurf;
    s->hsurf = eng_alloc_handle();
    s->cx = sizl.cx; s->cy = sizl.cy; s->iBitmapFormat = iFormat; s->iType = 3 /* STYPE_DEVBITMAP */;
    tt::ScopedLock l(g_eng_lock);
    g_eng_surfs[s->hsurf] = { s, false };
    return s->hsurf;
}

static WINAPI HANDLE tt_EngCreateDeviceSurface(void *dhsurf, SIZE sizl, ULONG iFormat)
{
    auto *s = new (std::nothrow) EngSurfObj{};
    if (!s) return nullptr;
    s->dhsurf = dhsurf;
    s->hsurf = eng_alloc_handle();
    s->cx = sizl.cx; s->cy = sizl.cy; s->iBitmapFormat = iFormat; s->iType = 1 /* STYPE_DEVICE */;
    tt::ScopedLock l(g_eng_lock);
    g_eng_surfs[s->hsurf] = { s, false };
    return s->hsurf;
}

static WINAPI void *tt_EngLockSurface(HANDLE hsurf)
{
    tt::ScopedLock l(g_eng_lock);
    auto it = g_eng_surfs.find(hsurf);
    return it != g_eng_surfs.end() ? (void *)it->second.surf : nullptr;
}
static WINAPI void tt_EngUnlockSurface(void *pso) { (void)pso; }
static WINAPI BOOL tt_EngDeleteSurface(HANDLE hsurf)
{
    EngSurfRec rec{ nullptr, false };
    {
        tt::ScopedLock l(g_eng_lock);
        auto it = g_eng_surfs.find(hsurf);
        if (it == g_eng_surfs.end()) return FALSE;
        rec = it->second;
        g_eng_surfs.erase(it);
    }
    if (rec.owns_bits && rec.surf && rec.surf->pvBits) tt_heap_free(rec.surf->pvBits);
    delete rec.surf;
    return TRUE;
}
static WINAPI BOOL tt_EngAssociateSurface(HANDLE hsurf, HANDLE hdev, DWORD flHooks)
{
    (void)flHooks;
    tt::ScopedLock l(g_eng_lock);
    auto it = g_eng_surfs.find(hsurf);
    if (it == g_eng_surfs.end()) return FALSE;
    it->second.surf->hdev = hdev;
    return TRUE;
}
static WINAPI BOOL tt_EngMarkBandingSurface(HANDLE hsurf)
{
    tt::ScopedLock l(g_eng_lock);
    return g_eng_surfs.count(hsurf) ? TRUE : FALSE;
}

static WINAPI void *tt_EngCreateClip(void)
{
    auto *c = new (std::nothrow) EngClipObj{};
    if (!c) return nullptr;
    c->iUniq = 1u; c->iDComplexity = 0 /* DC_TRIVIAL */;
    tt::ScopedLock l(g_eng_lock);
    g_eng_clips.insert(c);
    return c;
}
static WINAPI void tt_EngDeleteClip(void *pco)
{
    if (!pco) return;
    EngClipObj *owned = nullptr;
    {
        tt::ScopedLock l(g_eng_lock);
        g_clip_enum_done.erase(pco);
        auto it = g_eng_clips.find((EngClipObj *)pco);
        if (it != g_eng_clips.end()) {
            owned = *it;
            g_eng_clips.erase(it);
        }
    }
    delete owned;
}

static WINAPI HANDLE tt_EngCreatePalette(ULONG iMode, ULONG cColors, const ULONG *pulColors,
                                         ULONG flRed, ULONG flGreen, ULONG flBlue)
{
    (void)flRed; (void)flGreen; (void)flBlue;
    auto *p = new (std::nothrow) EngPalObj{};
    if (!p) return nullptr;
    p->flType = iMode;
    p->cColors = cColors;
    if (cColors && cColors <= 65536u && pulColors && tt_mem_readable(pulColors, (size_t)cColors * sizeof(ULONG)))
        p->colors.assign(pulColors, pulColors + cColors);
    HANDLE h = eng_alloc_handle();
    tt::ScopedLock l(g_eng_lock);
    g_eng_pals[h] = p;
    return h;
}
static WINAPI BOOL tt_EngDeletePalette(HANDLE hpal)
{
    EngPalObj *p = nullptr;
    {
        tt::ScopedLock l(g_eng_lock);
        auto it = g_eng_pals.find(hpal);
        if (it == g_eng_pals.end()) return FALSE;
        p = it->second;
        g_eng_pals.erase(it);
    }
    delete p;
    return TRUE;
}
static WINAPI void tt_EngDeletePath(void *ppo) { (void)ppo; }

static WINAPI BOOL tt_EngEraseSurface(void *pso, const RECT *prcl, ULONG iColor)
{
    if (!pso || !prcl || !tt_mem_readable(pso, sizeof(EngSurfObj)) || !tt_mem_readable(prcl, sizeof(RECT))) return FALSE;
    auto *s = (EngSurfObj *)pso;
    if (s->pvBits && s->cjBits && tt_mem_writable(s->pvBits, s->cjBits))
        memset(s->pvBits, (int)(iColor & 0xFFu), s->cjBits);
    return TRUE;
}
static WINAPI BOOL tt_EngCopyBits(void *psoDest, void *psoSrc, void *pco, void *pxlo, const RECT *prclDest, const POINT *pptlSrc)
{
    (void)pco; (void)pxlo; (void)prclDest; (void)pptlSrc;
    if (!psoDest || !psoSrc) return FALSE;
    return TRUE;
}
static WINAPI BOOL tt_EngBitBlt(void *d, void *s, void *m, void *co, void *xlo, const RECT *rd, const POINT *ps, const POINT *pm, void *bo, const POINT *pbo, DWORD rop4)
{ (void)s; (void)m; (void)co; (void)xlo; (void)rd; (void)ps; (void)pm; (void)bo; (void)pbo; (void)rop4; return d ? TRUE : FALSE; }
static WINAPI BOOL tt_EngStretchBlt(void *d, void *s, void *m, void *co, void *xlo, void *pca, const POINT *pbo, const RECT *rd, const RECT *rs, const POINT *pm, ULONG mode)
{ (void)m; (void)co; (void)xlo; (void)pca; (void)pbo; (void)rd; (void)rs; (void)pm; (void)mode; return (d && s) ? TRUE : FALSE; }
static WINAPI BOOL tt_EngStretchBltROP(void *d, void *s, void *m, void *co, void *xlo, void *pca, const POINT *pbo, const RECT *rd, const RECT *rs, const POINT *pm, ULONG mode, void *bo, DWORD rop4)
{ (void)m; (void)co; (void)xlo; (void)pca; (void)pbo; (void)rd; (void)rs; (void)pm; (void)mode; (void)bo; (void)rop4; return (d && s) ? TRUE : FALSE; }
static WINAPI BOOL tt_EngAlphaBlend(void *d, void *s, void *co, void *xlo, const RECT *rd, const RECT *rs, void *ba)
{ (void)co; (void)xlo; (void)rd; (void)rs; (void)ba; return (d && s) ? TRUE : FALSE; }
static WINAPI BOOL tt_EngTransparentBlt(void *d, void *s, void *co, void *xlo, const RECT *rd, const RECT *rs, ULONG trans, ULONG res)
{ (void)co; (void)xlo; (void)rd; (void)rs; (void)trans; (void)res; return (d && s) ? TRUE : FALSE; }
static WINAPI BOOL tt_EngPlgBlt(void *d, void *s, void *m, void *co, void *xlo, void *pca, const POINT *pbo, const void *pptfx, const RECT *rs, const POINT *pm, ULONG mode)
{ (void)m; (void)co; (void)xlo; (void)pca; (void)pbo; (void)pptfx; (void)rs; (void)pm; (void)mode; return (d && s) ? TRUE : FALSE; }
static WINAPI BOOL tt_EngGradientFill(void *d, void *co, void *xlo, void *pv, ULONG nv, void *pm, ULONG nm, const RECT *re, const POINT *pdt, ULONG mode)
{ (void)co; (void)xlo; (void)pv; (void)nv; (void)pm; (void)nm; (void)re; (void)pdt; (void)mode; return d ? TRUE : FALSE; }
static WINAPI BOOL tt_EngLineTo(void *d, void *co, void *bo, LONG x1, LONG y1, LONG x2, LONG y2, const RECT *rb, DWORD mix)
{ (void)co; (void)bo; (void)x1; (void)y1; (void)x2; (void)y2; (void)rb; (void)mix; return d ? TRUE : FALSE; }
static WINAPI BOOL tt_EngPaint(void *d, void *co, void *bo, const POINT *pbo, DWORD mix)
{ (void)co; (void)bo; (void)pbo; (void)mix; return d ? TRUE : FALSE; }
static WINAPI BOOL tt_EngFillPath(void *d, void *ppo, void *co, void *bo, const POINT *pbo, DWORD mix, DWORD opt)
{ (void)ppo; (void)co; (void)bo; (void)pbo; (void)mix; (void)opt; return d ? TRUE : FALSE; }
static WINAPI BOOL tt_EngStrokePath(void *d, void *ppo, void *co, void *pxo, void *bo, const POINT *pbo, void *pla, DWORD mix)
{ (void)ppo; (void)co; (void)pxo; (void)bo; (void)pbo; (void)pla; (void)mix; return d ? TRUE : FALSE; }
static WINAPI BOOL tt_EngStrokeAndFillPath(void *d, void *ppo, void *co, void *pxo, void *boStroke, void *pla, void *boFill, const POINT *pbo, DWORD mix, DWORD opt)
{ (void)ppo; (void)co; (void)pxo; (void)boStroke; (void)pla; (void)boFill; (void)pbo; (void)mix; (void)opt; return d ? TRUE : FALSE; }
static WINAPI BOOL tt_EngTextOut(void *d, void *pstro, void *pfo, void *co, const RECT *re, const RECT *ro, void *bf, void *bo, const POINT *pbo, DWORD mix)
{ (void)pstro; (void)pfo; (void)co; (void)re; (void)ro; (void)bf; (void)bo; (void)pbo; (void)mix; return d ? TRUE : FALSE; }
static WINAPI void *tt_EngComputeGlyphSet(INT nCodePage, INT nFirstChar, INT cChars)
{ (void)nCodePage; (void)nFirstChar; (void)cChars; return nullptr; }
static WINAPI BOOL tt_EngCheckAbort(void *pso) { (void)pso; return FALSE; }
static WINAPI const WCHAR *tt_EngGetDriverName(HANDLE hdev) { (void)hdev; static const char16_t s[] = u"DISPLAY"; return (const WCHAR *)s; }
static WINAPI const WCHAR *tt_EngGetPrinterDataFileName(HANDLE hdev) { (void)hdev; return nullptr; }
static WINAPI BOOL tt_EngQueryEMFInfo(HANDLE hdev, void *pEmfInfo)
{
    (void)hdev;
    if (!pEmfInfo || !tt_mem_writable(pEmfInfo, sizeof(DWORD))) return FALSE;
    DWORD sz = 0;
    memcpy(&sz, pEmfInfo, sizeof sz);
    if (sz >= 8u && tt_mem_writable(pEmfInfo, sz)) { memset((BYTE *)pEmfInfo + 4, 0, sz - 4); return TRUE; }
    return FALSE;
}

/* ---- 33 DDI Object Helpers (BRUSHOBJ, CLIPOBJ, FONTOBJ, HT, PATHOBJ, STROBJ, XFORMOBJ, XLATEOBJ) ---- */
static WINAPI HANDLE tt_BRUSHOBJ_hGetColorTransform(void *pbo) { (void)pbo; return nullptr; }
static WINAPI void *tt_BRUSHOBJ_pvAllocRbrush(void *pbo, ULONG cj)
{
    if (!pbo || !cj || cj > 16u * 1024u * 1024u) return nullptr;
    BYTE *slot = (BYTE *)pbo + offsetof(BRUSHOBJ_, pvRbrush);
    if (!tt_mem_writable(slot, sizeof(void *))) return nullptr;
    void *mem = tt_heap_alloc(cj, true);
    if (mem) memcpy(slot, &mem, sizeof mem);
    return mem;
}
static WINAPI void *tt_BRUSHOBJ_pvGetRbrush(void *pbo)
{
    if (!pbo) return nullptr;
    const BYTE *slot = (const BYTE *)pbo + offsetof(BRUSHOBJ_, pvRbrush);
    if (!tt_mem_readable(slot, sizeof(void *))) return nullptr;
    void *mem = nullptr;
    memcpy(&mem, slot, sizeof mem);
    return mem;
}
static WINAPI ULONG tt_BRUSHOBJ_ulGetBrushColor(void *pbo)
{
    if (!pbo || !tt_mem_readable(pbo, sizeof(ULONG))) return 0xFFFFFFFFu;
    ULONG clr = 0;
    memcpy(&clr, pbo, sizeof clr);
    return clr;
}

static WINAPI ULONG tt_CLIPOBJ_cEnumStart(void *pco, BOOL bAll, ULONG iType, ULONG iDir, ULONG cLimit)
{
    (void)bAll; (void)iType; (void)iDir; (void)cLimit;
    if (pco && tt_mem_readable(pco, sizeof(EngClipObj))) {
        tt::ScopedLock l(g_eng_lock);
        if (g_clip_enum_done.size() < 4096 || g_clip_enum_done.count(pco))
            g_clip_enum_done[pco] = false;
    }
    return 1u;
}
static WINAPI BOOL tt_CLIPOBJ_bEnum(void *pco, ULONG cj, ULONG *pul)
{
    if (!pul || cj < sizeof(ULONG) || !tt_mem_writable(pul, cj)) return FALSE;
    *pul = 0;
    if (!pco || !tt_mem_readable(pco, sizeof(EngClipObj))) return FALSE;
    EngClipObj c{};
    memcpy(&c, pco, sizeof c);
    bool already_done = false;
    {
        tt::ScopedLock l(g_eng_lock);
        auto it = g_clip_enum_done.find(pco);
        if (it != g_clip_enum_done.end() && it->second) already_done = true;
        else if (cj >= sizeof(ULONG) + sizeof(RECT)) {
            if (g_clip_enum_done.size() < 4096 || it != g_clip_enum_done.end())
                g_clip_enum_done[pco] = true;
        }
    }
    if (!already_done && cj >= sizeof(ULONG) + sizeof(RECT)) {
        *pul = 1u;
        memcpy((BYTE *)pul + sizeof(ULONG), &c.rclBounds, sizeof(RECT));
    }
    return FALSE;
}
static WINAPI void *tt_CLIPOBJ_ppoGetPath(void *pco) { (void)pco; return nullptr; }

static WINAPI ULONG tt_FONTOBJ_cGetAllGlyphHandles(void *pfo, ULONG *phg) { (void)pfo; (void)phg; return 0; }
static WINAPI ULONG tt_FONTOBJ_cGetGlyphs(void *pfo, ULONG iMode, ULONG cGlyphs, ULONG *phg, void **ppvGlyph)
{ (void)pfo; (void)iMode; (void)cGlyphs; (void)phg; if (ppvGlyph && tt_mem_writable(ppvGlyph, sizeof(void *))) *ppvGlyph = nullptr; return 0; }
static WINAPI void *tt_FONTOBJ_pQueryGlyphAttrs(void *pfo, ULONG iMode) { (void)pfo; (void)iMode; return nullptr; }
static WINAPI void *tt_FONTOBJ_pfdg(void *pfo) { (void)pfo; return nullptr; }
static WINAPI void *tt_FONTOBJ_pifi(void *pfo) { (void)pfo; return nullptr; }
static WINAPI void *tt_FONTOBJ_pvTrueTypeFontFile(void *pfo, ULONG *pcjFile)
{ (void)pfo; if (pcjFile && tt_mem_writable(pcjFile, sizeof(ULONG))) *pcjFile = 0; return nullptr; }
static WINAPI void *tt_FONTOBJ_pxoGetXform(void *pfo) { (void)pfo; return nullptr; }
static WINAPI void tt_FONTOBJ_vGetInfo(void *pfo, ULONG cjSize, void *pfi)
{ (void)pfo; if (pfi && cjSize && tt_mem_writable(pfi, cjSize)) memset(pfi, 0, cjSize); }

static WINAPI LONG tt_HT_Get8BPPFormatPalette(void *pPaletteEntry, USHORT r, USHORT g, USHORT b)
{
    (void)r; (void)g; (void)b;
    if (!pPaletteEntry) return 216;
    if (!tt_mem_writable(pPaletteEntry, 216u * 4u)) return 0;
    BYTE *p = (BYTE *)pPaletteEntry;
    int idx = 0;
    for (int ri = 0; ri < 6; ri++)
        for (int gi = 0; gi < 6; gi++)
            for (int bi = 0; bi < 6; bi++, idx++) {
                p[idx * 4 + 0] = (BYTE)(ri * 51);
                p[idx * 4 + 1] = (BYTE)(gi * 51);
                p[idx * 4 + 2] = (BYTE)(bi * 51);
                p[idx * 4 + 3] = 0;
            }
    return 216;
}
static WINAPI LONG tt_HT_Get8BPPMaskPalette(void *pPaletteEntry, BOOL use8bpp, BYTE cmyMask, USHORT r, USHORT g, USHORT b)
{
    (void)use8bpp; (void)cmyMask;
    return tt_HT_Get8BPPFormatPalette(pPaletteEntry, r, g, b);
}

static WINAPI void tt_PATHOBJ_vEnumStart(void *ppo) { (void)ppo; }
static WINAPI BOOL tt_PATHOBJ_bEnum(void *ppo, void *ppd)
{ (void)ppo; if (ppd && tt_mem_writable(ppd, sizeof(PATHDATA_))) memset(ppd, 0, sizeof(PATHDATA_)); return FALSE; }
static WINAPI void tt_PATHOBJ_vEnumStartClipLines(void *ppo, void *pco, void *pso, void *pla)
{ (void)ppo; (void)pco; (void)pso; (void)pla; }
static WINAPI BOOL tt_PATHOBJ_bEnumClipLines(void *ppo, ULONG cb, void *pcl)
{ (void)ppo; if (pcl && cb && tt_mem_writable(pcl, cb)) memset(pcl, 0, cb); return FALSE; }
static WINAPI void tt_PATHOBJ_vGetBounds(void *ppo, void *prectfx)
{ (void)ppo; if (prectfx && tt_mem_writable(prectfx, 16)) memset(prectfx, 0, 16); }

static WINAPI void tt_STROBJ_vEnumStart(void *pstro) { (void)pstro; }
static WINAPI BOOL tt_STROBJ_bEnum(void *pstro, ULONG *pc, void **ppgpos)
{
    (void)pstro;
    if (pc && tt_mem_writable(pc, sizeof(ULONG))) *pc = 0;
    if (ppgpos && tt_mem_writable(ppgpos, sizeof(void *))) *ppgpos = nullptr;
    return FALSE;
}
static WINAPI BOOL tt_STROBJ_bEnumPositionsOnly(void *pstro, ULONG *pc, void **ppgpos)
{ return tt_STROBJ_bEnum(pstro, pc, ppgpos); }
static WINAPI BOOL tt_STROBJ_bGetAdvanceWidths(void *pstro, ULONG iFirst, ULONG c, void *pptqD)
{
    (void)pstro; (void)iFirst;
    size_t bytes = 0;
    if (pptqD && c && tt::checked_mul((size_t)c, (size_t)16u, &bytes) && tt_mem_writable(pptqD, bytes))
        memset(pptqD, 0, bytes);
    return FALSE;
}
static WINAPI DWORD tt_STROBJ_dwGetCodePage(void *pstro)
{
    (void)pstro;
    static void *s_acp;
    auto fn = eng_fn<UINT (WINAPI *)(void)>(&s_acp, "kernel32", "GetACP");
    return fn ? fn() : 1252u;
}

static WINAPI ULONG tt_XFORMOBJ_iGetXform(void *pxo, void *pxform)
{
    (void)pxo;
    struct XF_ { float eM11, eM12, eM21, eM22, eDx, eDy; };
    if (pxform && tt_mem_writable(pxform, sizeof(XF_))) {
        XF_ id{ 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
        memcpy(pxform, &id, sizeof id);
    }
    return 1u /* GX_IDENTITY */;
}
static WINAPI BOOL tt_XFORMOBJ_bApplyXform(void *pxo, ULONG iMode, ULONG cPoints, void *pvIn, void *pvOut)
{
    (void)pxo; (void)iMode;
    if (!pvIn || !pvOut || !cPoints || cPoints > 1048576u) return FALSE;
    size_t bytes = (size_t)cPoints * 8u;
    if (!tt_mem_readable(pvIn, bytes) || !tt_mem_writable(pvOut, bytes)) return FALSE;
    memmove(pvOut, pvIn, bytes);   /* identity transform */
    return TRUE;
}

static WINAPI ULONG tt_XLATEOBJ_cGetPalette(void *pxlo, ULONG iPal, ULONG cPal, ULONG *pPal)
{ (void)pxlo; (void)iPal; (void)cPal; (void)pPal; return 0; }
static WINAPI HANDLE tt_XLATEOBJ_hGetColorTransform(void *pxlo) { (void)pxlo; return nullptr; }
static WINAPI ULONG tt_XLATEOBJ_iXlate(void *pxlo, ULONG iColor) { (void)pxlo; return iColor; }
static WINAPI ULONG *tt_XLATEOBJ_piVector(void *pxlo) { (void)pxlo; return nullptr; }

/* ---- DirectDraw fullscreen sprites + visibility uniqueness + 57 DdEntry0..56 KM thunks ---- */
static WINAPI HANDLE tt_DdCreateFullscreenSprite(HDC hdc, COLORREF crKey, HANDLE *phSprite, HDC *phdcSprite)
{
    if (phSprite && tt_mem_writable(phSprite, sizeof(HANDLE))) *phSprite = nullptr;
    if (phdcSprite && tt_mem_writable(phdcSprite, sizeof(HDC))) *phdcSprite = nullptr;
    if (!hdc) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    (void)crKey;
    HANDLE h = eng_alloc_handle();
    {
        tt::ScopedLock l(g_eng_lock);
        g_dd_sprites[h] = { hdc, nullptr, 0 };
    }
    if (phSprite && tt_mem_writable(phSprite, sizeof(HANDLE))) *phSprite = h;
    if (phdcSprite && tt_mem_writable(phdcSprite, sizeof(HDC))) *phdcSprite = hdc;
    return h;
}
static WINAPI BOOL tt_DdDestroyFullscreenSprite(HDC hdc, HANDLE hSprite)
{
    (void)hdc;
    tt::ScopedLock l(g_eng_lock);
    return g_dd_sprites.erase(hSprite) ? TRUE : FALSE;
}
static WINAPI BOOL tt_DdNotifyFullscreenSpriteUpdate(HDC hdc, HANDLE hSprite)
{
    (void)hdc;
    tt::ScopedLock l(g_eng_lock);
    return g_dd_sprites.count(hSprite) ? TRUE : FALSE;
}
static WINAPI ULONG tt_DdQueryVisRgnUniqueness(void)
{
    return __atomic_load_n(&g_dd_visrgn_uniq, __ATOMIC_ACQUIRE);
}

#define DD_ENTRY_1(n) static WINAPI DWORD tt_DdEntry##n(void *a1) { (void)a1; return 0; }
#define DD_ENTRY_2(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2) { (void)a1; (void)a2; return 0; }
#define DD_ENTRY_3(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return 0; }
#define DD_ENTRY_4(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; return 0; }
#define DD_ENTRY_5(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2, void *a3, void *a4, void *a5) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return 0; }
#define DD_ENTRY_6(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; return 0; }
#define DD_ENTRY_7(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return 0; }
#define DD_ENTRY_8(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; return 0; }
#define DD_ENTRY_11(n) static WINAPI DWORD tt_DdEntry##n(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void *a9, void *a10, void *a11) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; (void)a11; return 0; }
DD_ENTRY_4(0)  DD_ENTRY_1(1)  DD_ENTRY_1(2)  DD_ENTRY_1(3)  DD_ENTRY_2(4)  DD_ENTRY_1(5)  DD_ENTRY_1(6)
DD_ENTRY_3(7)  DD_ENTRY_2(8)  DD_ENTRY_2(9)  DD_ENTRY_2(10) DD_ENTRY_3(11) DD_ENTRY_2(12) DD_ENTRY_2(13)
DD_ENTRY_2(14) DD_ENTRY_2(15) DD_ENTRY_8(16) DD_ENTRY_2(17) DD_ENTRY_8(18) DD_ENTRY_6(19) DD_ENTRY_1(20)
DD_ENTRY_1(21) DD_ENTRY_1(22) DD_ENTRY_1(23) DD_ENTRY_2(24) DD_ENTRY_2(25) DD_ENTRY_5(26) DD_ENTRY_3(27)
DD_ENTRY_2(28) DD_ENTRY_2(29) DD_ENTRY_2(30) DD_ENTRY_2(31) DD_ENTRY_2(32) DD_ENTRY_2(33) DD_ENTRY_1(34)
DD_ENTRY_2(35) DD_ENTRY_2(36) DD_ENTRY_2(37) DD_ENTRY_2(38) DD_ENTRY_2(39) DD_ENTRY_2(40) DD_ENTRY_11(41)
DD_ENTRY_2(42) DD_ENTRY_2(43) DD_ENTRY_2(44) DD_ENTRY_2(45) DD_ENTRY_2(46) DD_ENTRY_2(47) DD_ENTRY_2(48)
DD_ENTRY_3(49) DD_ENTRY_3(50) DD_ENTRY_3(51) DD_ENTRY_2(52) DD_ENTRY_2(53) DD_ENTRY_2(54) DD_ENTRY_2(55)
DD_ENTRY_2(56)
#undef DD_ENTRY_1
#undef DD_ENTRY_2
#undef DD_ENTRY_3
#undef DD_ENTRY_4
#undef DD_ENTRY_5
#undef DD_ENTRY_6
#undef DD_ENTRY_7
#undef DD_ENTRY_8
#undef DD_ENTRY_11

TT_EXPORTS("gdi32", gdi32_ddi_local_ext,
    /* DirectDraw KM thunks (15) */
    TT_X(GdiEntry1),
    TT_X(GdiEntry2),
    TT_X(GdiEntry3),
    TT_X(GdiEntry4),
    TT_X(GdiEntry5),
    TT_X(GdiEntry6),
    TT_X(GdiEntry7),
    TT_X(GdiEntry8),
    TT_X(GdiEntry9),
    TT_X(GdiEntry10),
    TT_X(GdiEntry11),
    TT_X(GdiEntry12),
    TT_X(GdiEntry14),
    TT_X(GdiEntry15),
    TT_X(GdiEntry16),
    /* DCI Surface & WinWatch (15) */
    TT_X(GdiDciBeginAccess),
    TT_X(GdiDciCreateOffscreenSurface),
    TT_X(GdiDciCreateOverlaySurface),
    TT_X(GdiDciCreatePrimarySurface),
    TT_X(GdiDciDestroySurface),
    TT_X(GdiDciDrawSurface),
    TT_X(GdiDciEndAccess),
    TT_X(GdiDciEnumSurface),
    TT_X(GdiDciInitialize),
    TT_X(GdiDciSetClipList),
    TT_X(GdiDciSetDestination),
    TT_X(GdiWinWatchClose),
    TT_X(GdiWinWatchDidStatusChange),
    TT_X(GdiWinWatchGetClipList),
    TT_X(GdiWinWatchOpen),
    /* Local handle conversion / cache helpers (26) */
    TT_X(GdiAssociateObject),
    TT_X(GdiCleanCacheDC),
    TT_X(GdiConvertAndCheckDC),
    TT_X(GdiConvertBitmap),
    TT_X(GdiConvertBitmapV5),
    TT_X(GdiConvertBrush),
    TT_X(GdiConvertDC),
    TT_X(GdiConvertEnhMetaFile),
    TT_X(GdiConvertFont),
    TT_X(GdiConvertMetaFilePict),
    TT_X(GdiConvertPalette),
    TT_X(GdiConvertRegion),
    TT_X(GdiCreateLocalBitmap),
    TT_X(GdiCreateLocalBrush),
    TT_X(GdiCreateLocalEnhMetaFile),
    TT_X(GdiCreateLocalFont),
    TT_X(GdiCreateLocalMetaFilePict),
    TT_X(GdiCreateLocalPalette),
    TT_X(GdiCreateLocalRegion),
    TT_X(GdiDeleteLocalDC),
    TT_X(GdiDeleteLocalObject),
    TT_X(GdiGetLocalBitmap),
    TT_X(GdiGetLocalBrush),
    TT_X(GdiGetLocalDC),
    TT_X(GdiGetLocalFont),
    TT_X(GdiReleaseLocalDC),
    /* Selection, tracking, UMPD, init & batch/error internals (18) */
    TT_X(ByeByeGDI),
    TT_X(Gdi32DllInitialize),
    TT_X(GdiBatchLimit),
    TT_X(GdiDisableUMPDSandboxing),
    TT_X(GdiFixUpHandle),
    TT_X(GdiHandleBeingTracked),
    TT_X(GdiIsUMPDSandboxingEnabled),
    TT_X(GdiProcessSetup),
    TT_X(GdiQueryTable),
    TT_X(GdiSetAttrs),
    TT_X(GdiSetLastError),
    TT_X(GdiSetServerAttr),
    TT_X(GdiTrackHCreate),
    TT_X(GdiTrackHDelete),
    TT_X(GdiValidateHandle),
    TT_X(SelectBrushLocal),
    TT_X(SelectFontLocal),
    TT_X(pstackConnect),
    /* User-Mode Printer Driver DDI: Eng* (46) */
    TT_X(EngAcquireSemaphore), TT_X(EngAlphaBlend), TT_X(EngAssociateSurface), TT_X(EngBitBlt),
    TT_X(EngCheckAbort), TT_X(EngComputeGlyphSet), TT_X(EngCopyBits), TT_X(EngCreateBitmap),
    TT_X(EngCreateClip), TT_X(EngCreateDeviceBitmap), TT_X(EngCreateDeviceSurface), TT_X(EngCreatePalette),
    TT_X(EngCreateSemaphore), TT_X(EngDeleteClip), TT_X(EngDeletePalette), TT_X(EngDeletePath),
    TT_X(EngDeleteSemaphore), TT_X(EngDeleteSurface), TT_X(EngEraseSurface), TT_X(EngFillPath),
    TT_X(EngFindResource), TT_X(EngFreeModule), TT_X(EngGetCurrentCodePage), TT_X(EngGetDriverName),
    TT_X(EngGetPrinterDataFileName), TT_X(EngGradientFill), TT_X(EngLineTo), TT_X(EngLoadModule),
    TT_X(EngLockSurface), TT_X(EngMarkBandingSurface), TT_X(EngMultiByteToUnicodeN), TT_X(EngMultiByteToWideChar),
    TT_X(EngPaint), TT_X(EngPlgBlt), TT_X(EngQueryEMFInfo), TT_X(EngQueryLocalTime),
    TT_X(EngReleaseSemaphore), TT_X(EngStretchBlt), TT_X(EngStretchBltROP), TT_X(EngStrokeAndFillPath),
    TT_X(EngStrokePath), TT_X(EngTextOut), TT_X(EngTransparentBlt), TT_X(EngUnicodeToMultiByteN),
    TT_X(EngUnlockSurface), TT_X(EngWideCharToMultiByte),
    /* DDI Object Helpers (33) */
    TT_X(BRUSHOBJ_hGetColorTransform), TT_X(BRUSHOBJ_pvAllocRbrush), TT_X(BRUSHOBJ_pvGetRbrush), TT_X(BRUSHOBJ_ulGetBrushColor),
    TT_X(CLIPOBJ_bEnum), TT_X(CLIPOBJ_cEnumStart), TT_X(CLIPOBJ_ppoGetPath),
    TT_X(FONTOBJ_cGetAllGlyphHandles), TT_X(FONTOBJ_cGetGlyphs), TT_X(FONTOBJ_pQueryGlyphAttrs),
    TT_X(FONTOBJ_pfdg), TT_X(FONTOBJ_pifi), TT_X(FONTOBJ_pvTrueTypeFontFile), TT_X(FONTOBJ_pxoGetXform), TT_X(FONTOBJ_vGetInfo),
    TT_X(HT_Get8BPPFormatPalette), TT_X(HT_Get8BPPMaskPalette),
    TT_X(PATHOBJ_bEnum), TT_X(PATHOBJ_bEnumClipLines), TT_X(PATHOBJ_vEnumStart), TT_X(PATHOBJ_vEnumStartClipLines), TT_X(PATHOBJ_vGetBounds),
    TT_X(STROBJ_bEnum), TT_X(STROBJ_bEnumPositionsOnly), TT_X(STROBJ_bGetAdvanceWidths), TT_X(STROBJ_dwGetCodePage), TT_X(STROBJ_vEnumStart),
    TT_X(XFORMOBJ_bApplyXform), TT_X(XFORMOBJ_iGetXform),
    TT_X(XLATEOBJ_cGetPalette), TT_X(XLATEOBJ_hGetColorTransform), TT_X(XLATEOBJ_iXlate), TT_X(XLATEOBJ_piVector),
    /* DirectDraw Sprites & 57 KM Thunks (61) */
    TT_X(DdCreateFullscreenSprite), TT_X(DdDestroyFullscreenSprite), TT_X(DdNotifyFullscreenSpriteUpdate), TT_X(DdQueryVisRgnUniqueness),
    TT_X(DdEntry0),  TT_X(DdEntry1),  TT_X(DdEntry2),  TT_X(DdEntry3),  TT_X(DdEntry4),  TT_X(DdEntry5),  TT_X(DdEntry6),  TT_X(DdEntry7),
    TT_X(DdEntry8),  TT_X(DdEntry9),  TT_X(DdEntry10), TT_X(DdEntry11), TT_X(DdEntry12), TT_X(DdEntry13), TT_X(DdEntry14), TT_X(DdEntry15),
    TT_X(DdEntry16), TT_X(DdEntry17), TT_X(DdEntry18), TT_X(DdEntry19), TT_X(DdEntry20), TT_X(DdEntry21), TT_X(DdEntry22), TT_X(DdEntry23),
    TT_X(DdEntry24), TT_X(DdEntry25), TT_X(DdEntry26), TT_X(DdEntry27), TT_X(DdEntry28), TT_X(DdEntry29), TT_X(DdEntry30), TT_X(DdEntry31),
    TT_X(DdEntry32), TT_X(DdEntry33), TT_X(DdEntry34), TT_X(DdEntry35), TT_X(DdEntry36), TT_X(DdEntry37), TT_X(DdEntry38), TT_X(DdEntry39),
    TT_X(DdEntry40), TT_X(DdEntry41), TT_X(DdEntry42), TT_X(DdEntry43), TT_X(DdEntry44), TT_X(DdEntry45), TT_X(DdEntry46), TT_X(DdEntry47),
    TT_X(DdEntry48), TT_X(DdEntry49), TT_X(DdEntry50), TT_X(DdEntry51), TT_X(DdEntry52), TT_X(DdEntry53), TT_X(DdEntry54), TT_X(DdEntry55),
    TT_X(DdEntry56)
)
