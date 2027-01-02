/*
 * gdi_opm_icm_dpi.cpp: gdi32.dll Wave GDI-1 (Topic 555) — 50 exports covering:
 *   - ICM / Color Management (6): CheckColorsInGamut, ColorCorrectPalette, ColorMatchToTarget,
 *     LoadImageColorMatcherA/W, FreeImageColorMatcher
 *   - OPM / COPP / HDCP Certificates (13): GetSuggestedOPMProtectedOutputArraySize,
 *     CreateOPMProtectedOutputs, CreateOPMProtectedOutput, DestroyOPMProtectedOutput,
 *     GetCertificateSize, GetCertificate, GetCertificateSizeByHandle, GetCertificateByHandle,
 *     GetOPMRandomNumber, SetOPMSigningKeyAndSequenceNumbers, ConfigureOPMProtectedOutput,
 *     GetOPMInformation, GetCOPPCompatibleOPMInformation
 *   - Physical Monitors (5): GetNumberOfPhysicalMonitors, GetPhysicalMonitors,
 *     GetPhysicalMonitorDescription, DestroyPhysicalMonitorInternal,
 *     GetPhysicalMonitorFromTargetInternal
 *   - DX / DWM Surface Rendering & Session DIBs (6): CreateBitmapFromDxSurface,
 *     CreateBitmapFromDxSurface2, BeginGdiRendering, EndGdiRendering,
 *     CreateSessionMappedDIBSection, DwmCreatedBitmapRemotingOutput
 *   - DPI Scaling, Bitmap/Brush Attributes, PolyPatBlt, SetLayoutWidth (15):
 *     SetBitmapAttributes, ClearBitmapAttributes, GetBitmapAttributes,
 *     SetBrushAttributes, ClearBrushAttributes, GetBrushAttributes,
 *     GetDCDpiScaleValue, GetBitmapDpiScaleValue, CreateScaledCompatibleBitmap,
 *     CreateDPIScaledDIBSection, GetCurrentDpiInfo, ScaleRgn, ScaleValues,
 *     PolyPatBlt, SetLayoutWidth
 *   - Display / Fullscreen / Screen DC Internals (5): GdiFullscreenControl,
 *     GdiGetBitmapBitsSize, GdiGetDC, GdiIsScreenDC, GdiReleaseDC
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "gdi_internal.h"
#include "display.h"
#include "user.h"
#include "nls.h"

#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <wctype.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

/* ---- NTSTATUS & graphics status constants ---- */
constexpr NTSTATUS ST_SUCCESS_                                     = 0x00000000;
constexpr NTSTATUS ST_ACCESS_VIOLATION_                            = (NTSTATUS)0xC0000005u;
constexpr NTSTATUS ST_INVALID_HANDLE_                              = (NTSTATUS)0xC0000008u;
constexpr NTSTATUS ST_INVALID_PARAMETER_                           = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS ST_NO_MEMORY_                                   = (NTSTATUS)0xC0000017u;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_                            = (NTSTATUS)0xC0000023u;
constexpr NTSTATUS ST_NOT_SUPPORTED_                               = (NTSTATUS)0xC00000BBu;
constexpr NTSTATUS ST_GRAPHICS_INVALID_DISPLAY_ADAPTER_            = (NTSTATUS)0xC01E0002u;
constexpr NTSTATUS ST_GRAPHICS_MONITOR_NOT_CONNECTED_              = (NTSTATUS)0xC01E0338u;
constexpr NTSTATUS ST_GRAPHICS_OPM_NOT_SUPPORTED_                  = (NTSTATUS)0xC01E0500u;
constexpr NTSTATUS ST_GRAPHICS_COPP_NOT_SUPPORTED_                 = (NTSTATUS)0xC01E0501u;
constexpr NTSTATUS ST_GRAPHICS_UAB_NOT_SUPPORTED_                  = (NTSTATUS)0xC01E0502u;
constexpr NTSTATUS ST_GRAPHICS_OPM_PARAMETER_ARRAY_TOO_SMALL_      = (NTSTATUS)0xC01E0504u;
constexpr NTSTATUS ST_GRAPHICS_OPM_INVALID_HANDLE_                 = (NTSTATUS)0xC01E050Cu;
constexpr NTSTATUS ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_    = (NTSTATUS)0xC01E058Cu;

constexpr DWORD ERR_INVALID_STATE_ = 5023u;
constexpr DWORD ERR_NOACCESS_      = 998u;
constexpr DWORD ERR_MOD_NOT_FOUND_ = 126u;

/* ---- Custom TT_OBJ_CUSTOM kinds ---- */
constexpr int TT_ICM_MATCHER_KIND_ = 0x49434D4D; /* 'ICMM' */
constexpr int TT_PHYS_MON_KIND_    = 0x504D4F4E; /* 'PMON' */
constexpr int TT_OPM_OUT_KIND_     = 0x4F504D4F; /* 'OPMO' */

/* ---- OPM buffer sizes (opmapi.h) ---- */
constexpr size_t OPM_RANDOM_NUMBER_BYTES_            = 16;
constexpr size_t OPM_ENCRYPTED_INIT_PARAMS_BYTES_    = 256;
constexpr size_t OPM_CONFIGURE_PARAMS_BYTES_         = 4096;
constexpr size_t OPM_GET_INFO_PARAMS_BYTES_          = 4112; /* OMAC(16)+Rand(16)+GUID(16)+Seq(4)+Cb(4)+Data(4056) */
constexpr size_t OPM_COPP_GET_INFO_PARAMS_BYTES_     = 4096; /* Rand(16)+GUID(16)+Seq(4)+Cb(4)+Data(4056) */
constexpr size_t OPM_REQUESTED_INFO_BYTES_           = 4096;

/* ---- Color space structs matching wingdi.h / gdi_ext.cpp ---- */
struct CIEXYZ_GDI_ { LONG ciexyzX, ciexyzY, ciexyzZ; };
struct CIEXYZTRIPLE_GDI_ { CIEXYZ_GDI_ ciexyzRed, ciexyzGreen, ciexyzBlue; };
struct LOGCOLORSPACEW_GDI_ {
    DWORD lcsSignature;
    DWORD lcsVersion;
    DWORD lcsSize;
    LONG  lcsCSType;
    LONG  lcsIntent;
    CIEXYZTRIPLE_GDI_ lcsEndpoints;
    DWORD lcsGammaRed;
    DWORD lcsGammaGreen;
    DWORD lcsGammaBlue;
    WCHAR lcsFilename[260];
};
static_assert(sizeof(LOGCOLORSPACEW_GDI_) == 588, "LOGCOLORSPACEW size");

struct RGBTRIPLE_GDI_ {
    BYTE rgbtBlue;
    BYTE rgbtGreen;
    BYTE rgbtRed;
};
static_assert(sizeof(RGBTRIPLE_GDI_) == 3, "RGBTRIPLE size");

struct LUID_GDI_ {
    DWORD LowPart;
    LONG  HighPart;
};
static_assert(sizeof(LUID_GDI_) == 8, "LUID size");

struct POLYPATBLT_GDI_ {
    int     nXLeft;
    int     nYLeft;
    int     nWidth;
    int     nHeight;
    HGDIOBJ hBrush;
};
static_assert(sizeof(POLYPATBLT_GDI_) == (TT_64 ? 24 : 20), "POLYPATBLT ABI size");

struct GDI_DPI_INFO_ {
    int32_t relative_scale;
    int32_t min_relative_scale;
    int32_t max_relative_scale;
    UINT    cur_dpi;
    UINT    scale_factor;
    UINT    min_scale_factor;
    UINT    max_scale_factor;
    UINT    reserved;
};
static_assert(sizeof(GDI_DPI_INFO_) == 32, "GDI_DPI_INFO_ size");

/* ---- Custom handle payload structs ---- */
struct icm_matcher_data {
    HMODULE hmod = nullptr;
    std::u16string name;
};

struct phys_mon_data {
    int monitor_idx = 0;
    std::u16string description;
    std::unordered_map<DWORD, DWORD> vcp_values;
};

void destroy_icm_matcher(void *p)
{
    auto *d = static_cast<icm_matcher_data *>(p);
    if (!d) return;
    if (d->hmod) {
        typedef BOOL (WINAPI *fl_t)(HMODULE);
        static void *slot;
        auto fn = (fl_t)tt_cached_builtin(&slot, "kernel32", "FreeLibrary");
        if (fn) fn(d->hmod);
    }
    delete d;
}

void destroy_phys_mon(void *p)
{
    delete static_cast<phys_mon_data *>(p);
}

/* ---- Side-table state (NEVER nested with gdi_lock()) ---- */
struct color_match_state {
    const gdi_obj *obj = nullptr;
    HDC target_dc = nullptr;
    bool enabled = false;
};

struct layout_width_entry {
    const gdi_obj *obj = nullptr;
    LONG wox = 0;
};

struct dpi_scale_entry {
    const gdi_obj *obj = nullptr;
    UINT scale = 1;
};

struct dx_bm_state {
    const gdi_obj *obj = nullptr;
    DWORD format = 0;
    DWORD subresource = 0;
    DWORD flags = 0;
    HANDLE dx_surface = nullptr;
    bool in_gdi_render = false;
};

pthread_mutex_t g_opm_icm_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HDC, color_match_state> g_dc_color_match;
std::unordered_map<HDC, layout_width_entry> g_dc_layout_width;
std::unordered_map<HGDIOBJ, dpi_scale_entry> g_bitmap_dpi_scale;
std::unordered_map<HGDIOBJ, dx_bm_state> g_dx_surface_bitmaps;
size_t g_dc_color_match_prune_at = 64;
size_t g_dc_layout_width_prune_at = 64;
size_t g_bitmap_dpi_scale_prune_at = 64;
size_t g_dx_surface_bitmaps_prune_at = 64;
std::unordered_set<HGDIOBJ> g_user_stock_objs;
std::unordered_map<HANDLE, HDC> g_spool_dc_map;
std::unordered_set<HDC> g_gdi_dc_owned;
uint32_t g_dwm_remoting_outputs = 0;
uint32_t g_opm_has_dc = 0;
uint32_t g_opm_has_obj = 0;

extern "C" void tt_gdi_opm_dc_erase(HDC hdc)
{
    if (!hdc || !__atomic_load_n(&g_opm_has_dc, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(g_opm_icm_lock);
    g_dc_color_match.erase(hdc);
    if (g_dc_color_match.empty()) g_dc_color_match_prune_at = 64;
    g_dc_layout_width.erase(hdc);
    if (g_dc_layout_width.empty()) g_dc_layout_width_prune_at = 64;
    if (g_gdi_dc_owned.erase(hdc)) {
        for (auto sit = g_spool_dc_map.begin(); sit != g_spool_dc_map.end(); ) {
            if (sit->second == hdc) sit = g_spool_dc_map.erase(sit);
            else ++sit;
        }
    }
    if (g_dc_color_match.empty() && g_dc_layout_width.empty() && g_gdi_dc_owned.empty() && g_spool_dc_map.empty())
        __atomic_store_n(&g_opm_has_dc, 0u, __ATOMIC_RELEASE);
}

extern "C" void tt_gdi_opm_obj_erase(HGDIOBJ obj)
{
    if (!obj || !__atomic_load_n(&g_opm_has_obj, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(g_opm_icm_lock);
    g_bitmap_dpi_scale.erase(obj);
    if (g_bitmap_dpi_scale.empty()) g_bitmap_dpi_scale_prune_at = 64;
    g_dx_surface_bitmaps.erase(obj);
    if (g_dx_surface_bitmaps.empty()) g_dx_surface_bitmaps_prune_at = 64;
    g_user_stock_objs.erase(obj);
    if (g_bitmap_dpi_scale.empty() && g_dx_surface_bitmaps.empty() && g_user_stock_objs.empty())
        __atomic_store_n(&g_opm_has_obj, 0u, __ATOMIC_RELEASE);
}

/* ---- Helper: builtin lookup ---- */
template <class F>
F cached_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}

/* ---- Helper: map NTSTATUS probe failure to Win32 LastError ---- */
DWORD nt_probe_to_win32(NTSTATUS st)
{
    return st == ST_ACCESS_VIOLATION_ ? ERR_NOACCESS_ : ERROR_INVALID_PARAMETER;
}

/* ---- Helper: case-insensitive ASCII/UTF-16 string compare ---- */
bool ieq_u16_w(const std::u16string &a, const WCHAR *b)
{
    if (!b) return false;
    size_t alen = a.size();
    while (alen > 0 && a[alen - 1] == 0) alen--;
    size_t i = 0;
    for (; i < alen && b[i]; i++) {
        if (tt_upcase16_hot(a[i]) != tt_upcase16_hot(b[i])) return false;
    }
    return i == alen && b[i] == 0;
}

bool ieq_u16_ascii(const std::u16string &a, const char *b)
{
    size_t alen = a.size();
    while (alen > 0 && a[alen - 1] == 0) alen--;
    size_t i = 0;
    for (; i < alen && b[i]; i++) {
        char16_t c = a[i];
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
        char bc = b[i];
        if (bc >= 'A' && bc <= 'Z') bc = (char)(bc - 'A' + 'a');
        if (c != (char16_t)(unsigned char)bc) return false;
    }
    return i == alen && b[i] == 0;
}

/* ---- Helper: resolve UNICODE_STRING display device name to monitor index ---- */
WINAPI bool resolve_display_device(const UNICODE_STRING *pstrDeviceName, int *mon_out, NTSTATUS *st_out)
{
    if (!pstrDeviceName) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    std::u16string dev;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_unicode_string(pstrDeviceName, dev, &pst)) {
        *st_out = pst;
        return false;
    }
    size_t len = dev.size();
    while (len > 0 && dev[len - 1] == 0) len--;
    if (len == 0) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    int n = tt_wl_monitor_count();
    for (int i = 0; i < n; i++) {
        tt_monitor *m = tt_wl_monitor(i);
        if (m && ieq_u16_w(dev, m->device)) {
            *mon_out = i;
            return true;
        }
    }
    *st_out = ST_GRAPHICS_INVALID_DISPLAY_ADAPTER_;
    return false;
}

/* ---- Helper: build monitor description string for monitor index ---- */
std::u16string monitor_description_u16(int mon_idx)
{
    tt_display_mon dm = {};
    tt_display_monitor(mon_idx, &dm);
    const char *src = dm.name[0] ? dm.name : (dm.edid_ok ? "Generic PnP Monitor" : "Generic Non-PnP Monitor");
    std::u16string out;
    out.reserve(64);
    for (size_t i = 0; src[i] && i < 127; i++) out.push_back((char16_t)(unsigned char)src[i]);
    return out;
}

/* ---- Helper: allocate a TT_PHYS_MON_KIND handle for monitor index ---- */
HANDLE alloc_phys_mon_handle(int mon_idx, tt::Ref *hold_out = nullptr)
{
    auto *d = new (std::nothrow) phys_mon_data();
    if (!d) return nullptr;
    d->monitor_idx = mon_idx;
    d->description = monitor_description_u16(mon_idx);
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete d; return nullptr; }
    o->u.custom.kind = TT_PHYS_MON_KIND_;
    o->u.custom.data = d;
    o->u.custom.destroy = destroy_phys_mon;
    tt::Ref hold(hold_out && tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return nullptr; }
    if (hold_out) *hold_out = std::move(hold);
    return h;
}

/* ---- Helper: validate an OPM protected output handle ---- */
bool is_valid_opm_handle(HANDLE h)
{
    if (!h) return false;
    tt_object *o = tt_handle_get(h, TT_OBJ_CUSTOM);
    if (!o) return false;
    bool ok = (o->u.custom.kind == TT_OPM_OUT_KIND_);
    tt_object_release(o);
    return ok;
}

/* ---- Helper: query DC's LOGCOLORSPACEW via guest-heap buffer (never pass host stack to gdi32!) ---- */
bool query_dc_color_space(HDC hdc, LOGCOLORSPACEW_GDI_ *out)
{
    typedef HANDLE (WINAPI *gcs_t)(HDC);
    typedef BOOL (WINAPI *glcs_t)(HANDLE, LOGCOLORSPACEW_GDI_ *, DWORD);
    typedef HANDLE (WINAPI *gph_t)(void);
    typedef void *(WINAPI *ha_t)(HANDLE, DWORD, SIZE_T);
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    static void *s1, *s2, *s3, *s4, *s5;
    auto pGcs = cached_fn<gcs_t>(&s1, "gdi32", "GetColorSpace");
    auto pGlcs = cached_fn<glcs_t>(&s2, "gdi32", "GetLogColorSpaceW");
    auto pGph = cached_fn<gph_t>(&s3, "kernel32", "GetProcessHeap");
    auto pHa = cached_fn<ha_t>(&s4, "kernel32", "HeapAlloc");
    auto pHf = cached_fn<hf_t>(&s5, "kernel32", "HeapFree");
    if (!pGcs || !pGlcs || !pGph || !pHa || !pHf) return false;
    HANDLE hcs = pGcs(hdc);
    if (!hcs) return false;
    HANDLE heap = pGph();
    if (!heap) return false;
    auto *gbuf = (LOGCOLORSPACEW_GDI_ *)pHa(heap, 8u /* HEAP_ZERO_MEMORY */, sizeof(LOGCOLORSPACEW_GDI_));
    if (!gbuf) return false;
    BOOL ok = pGlcs(hcs, gbuf, (DWORD)sizeof(LOGCOLORSPACEW_GDI_));
    if (ok) memcpy(out, gbuf, sizeof(*out));
    pHf(heap, 0, gbuf);
    return ok != FALSE;
}

/* ---- Helper: query DC DPI scale value (>= 1 for valid DC, 0 for invalid DC) ---- */
UINT query_dc_dpi_scale(HDC hdc)
{
    HWND hwnd = nullptr;
    int mon = 0;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) return 0;
        hwnd = (dc->kind == 1) ? dc->hwnd : nullptr;
        mon = dc->monitor;
    }
    UINT dpi = 96;
    if (hwnd) {
        typedef UINT (WINAPI *gdfw_t)(HWND);
        static void *slot;
        auto fn = cached_fn<gdfw_t>(&slot, "user32", "GetDpiForWindow");
        if (fn) {
            UINT wd = fn(hwnd);
            if (wd >= 96) dpi = wd;
        }
    } else {
        int cnt = tt_wl_monitor_count();
        if (mon >= 0 && mon < cnt) {
            tt_monitor *m = tt_wl_monitor(mon);
            if (m && m->scale > 1.0) dpi = (UINT)lround(96.0 * m->scale);
        }
        if (dpi <= 96) {
            typedef UINT (WINAPI *gdfs_t)(void);
            static void *slot;
            auto fn = cached_fn<gdfs_t>(&slot, "user32", "GetDpiForSystem");
            if (fn) {
                UINT sd = fn();
                if (sd >= 96) dpi = sd;
            }
        }
    }
    if (dpi < 96) dpi = 96;
    UINT scale = (dpi + 48u) / 96u;
    return scale >= 1u ? scale : 1u;
}

/* ---- Helper: probe & snapshot guest BITMAPINFO safely (TOCTOU-proof header pinning) ---- */
bool probe_and_snapshot_bmi(const void *pbmi, UINT usage, std::vector<uint8_t> &snap,
                            bool *is_core, LONG *out_w, LONG *out_h, WORD *out_bpp,
                            DWORD *out_comp, DWORD *out_szimg, DWORD *err_out)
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
    int entry_sz = 0;
    unsigned bpp = 0, clr = 0;
    DWORD comp = 0, szimg = 0;
    LONG w = 0, h = 0;
    WORD core_words[4] = {};
    BIH hdr = {};
    if (bsz == 12u) {
        if (!tt_probe_read_range(pbmi, 12u, &pst)) {
            *err_out = nt_probe_to_win32(pst);
            return false;
        }
        if (!tt_peek_copy(core_words, (const uint8_t *)pbmi + 4, sizeof core_words)) {
            *err_out = ERROR_NOACCESS;
            return false;
        }
        w = (LONG)core_words[0];
        h = (LONG)core_words[1];
        bpp = core_words[3];
        comp = 0;
        szimg = 0;
        *is_core = true;
        table_off = 12u;
        entry_sz = (usage == 1u) ? 2 : (usage == 2u) ? 0 : 3;
    } else if (bsz >= 40u && bsz <= 4096u) {
        if (!tt_probe_read_range(pbmi, bsz, &pst)) {
            *err_out = nt_probe_to_win32(pst);
            return false;
        }
        if (!tt_peek_copy(&hdr, pbmi, sizeof hdr)) {
            *err_out = ERROR_NOACCESS;
            return false;
        }
        /* Pin hdr.biSize to the already-validated bsz (eliminates TOCTOU on biSize). */
        hdr.biSize = bsz;
        w = hdr.biWidth;
        h = hdr.biHeight;
        bpp = hdr.biBitCount;
        comp = hdr.biCompression;
        szimg = hdr.biSizeImage;
        clr = hdr.biClrUsed;
        *is_core = false;
        size_t min_hdr = (comp == 6u) ? 56u : (comp == 3u) ? 52u : 40u;
        table_off = std::max<size_t>(bsz, min_hdr);
        entry_sz = (usage == 1u) ? 2 : (usage == 2u) ? 0 : 4;
    } else {
        return false;
    }

    size_t colors = 0;
    if (bpp > 0 && bpp <= 8u) {
        size_t max_c = (size_t)1u << bpp;
        colors = clr ? std::min<size_t>(clr, max_c) : max_c;
    }
    size_t table_bytes = 0, total_bytes = 0;
    if (!tt::checked_mul(colors, (size_t)entry_sz, &table_bytes) ||
        !tt::checked_add(table_off, table_bytes, &total_bytes)) {
        return false;
    }
    if (!tt_probe_read_range(pbmi, total_bytes, &pst)) {
        *err_out = nt_probe_to_win32(pst);
        return false;
    }
    if (!tt::try_vec_grow(snap, total_bytes)) {
        *err_out = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    snap.resize(total_bytes);
    if (!tt_peek_copy(snap.data(), pbmi, total_bytes)) {
        snap.clear();
        *err_out = ERROR_NOACCESS;
        return false;
    }
    /* Write back the exact validated header prefix so concurrent guest mutation cannot
     * desynchronize snap's header from snap.size() before dib_parse() reads it. */
    if (*is_core) {
        memcpy(snap.data(), &bsz, sizeof bsz);
        memcpy(snap.data() + 4, core_words, sizeof core_words);
    } else {
        memcpy(snap.data(), &hdr, sizeof hdr);
    }
    *out_w = w;
    *out_h = h;
    *out_bpp = (WORD)bpp;
    *out_comp = comp;
    *out_szimg = szimg;
    return true;
}

/* ---- Helper: prune stale GDI handle entries from side maps (no nested locks) ---- */
template <class MapT>
void prune_stale_gdi_map(MapT &m, size_t &prune_at, int gdi_type)
{
    std::vector<std::pair<HGDIOBJ, const gdi_obj *>> snap;
    {
        tt::SysvScopedLock l(g_opm_icm_lock);
        if (m.size() < prune_at) return;
        if (!tt::try_vec_grow(snap, m.size())) return;
        for (const auto &kv : m) snap.push_back({ kv.first, kv.second.obj });
        size_t sz = m.size();
        prune_at = std::max<size_t>(64, sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
    }
    std::vector<std::pair<HGDIOBJ, const gdi_obj *>> dead;
    {
        gdi_guard g;
        for (const auto &kv : snap) {
            gdi_obj *cur = gdi_get(kv.first, gdi_type);
            if (!cur || cur != kv.second) {
                if (!tt::try_vec_grow(dead, dead.size() + 1u)) break;
                dead.push_back(kv);
            }
        }
    }
    if (!dead.empty()) {
        tt::SysvScopedLock l(g_opm_icm_lock);
        for (const auto &kv : dead) {
            auto it = m.find(kv.first);
            if (it != m.end() && it->second.obj == kv.second) m.erase(it);
        }
        size_t sz = m.size();
        prune_at = std::max<size_t>(64, sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
    }
}

/* ---- Helper: internal LoadImageColorMatcher implementation (host UTF-16 string) ---- */
HANDLE load_icm_matcher_impl(std::u16string name)
{
    if (name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    HMODULE hmod = nullptr;
    bool builtin_cmm = ieq_u16_ascii(name, "icm32") || ieq_u16_ascii(name, "icm32.dll") ||
                       ieq_u16_ascii(name, "mscms") || ieq_u16_ascii(name, "mscms.dll");
    if (!builtin_cmm) {
        typedef HMODULE (WINAPI *llw_t)(LPCWSTR);
        static void *slot;
        auto pLoad = cached_fn<llw_t>(&slot, "kernel32", "LoadLibraryW");
        if (!pLoad) {
            tt_set_last_error(ERR_MOD_NOT_FOUND_);
            return nullptr;
        }
        hmod = pLoad((LPCWSTR)name.c_str());
        if (!hmod) {
            if (!tt_get_last_error()) tt_set_last_error(ERR_MOD_NOT_FOUND_);
            return nullptr;
        }
    }
    auto *d = new (std::nothrow) icm_matcher_data();
    if (!d) {
        if (hmod) {
            typedef BOOL (WINAPI *fl_t)(HMODULE);
            static void *fslot;
            auto pFree = cached_fn<fl_t>(&fslot, "kernel32", "FreeLibrary");
            if (pFree) pFree(hmod);
        }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    d->hmod = hmod;
    d->name = std::move(name);
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        destroy_icm_matcher(d);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    o->u.custom.kind = TT_ICM_MATCHER_KIND_;
    o->u.custom.data = d;
    o->u.custom.destroy = destroy_icm_matcher;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return h;
}

/* ---- Helper: convert 2.30 fixed-point FXPT2DOT30 to double ---- */
double fx2dot30(LONG v)
{
    return (double)v / 1073741824.0;
}

/* ---- Helper: convert 16.16 fixed-point gamma to double (default 2.2) ---- */
double gamma_from_lcs(DWORD g)
{
    if (g == 0) return 2.2;
    double v = (double)g / 65536.0;
    if (v < 0.2 || v > 10.0) return 2.2;
    return v;
}

/* ---- Helper: check whether LOGCOLORSPACEW is a calibrated RGB space with valid endpoints ---- */
bool lcs_has_calibrated_matrix(const LOGCOLORSPACEW_GDI_ &lcs, double mat[3][3], double gam[3])
{
    if (lcs.lcsCSType != 0 /* LCS_CALIBRATED_RGB */) return false;
    double rx = fx2dot30(lcs.lcsEndpoints.ciexyzRed.ciexyzX);
    double ry = fx2dot30(lcs.lcsEndpoints.ciexyzRed.ciexyzY);
    double rz = fx2dot30(lcs.lcsEndpoints.ciexyzRed.ciexyzZ);
    double gx = fx2dot30(lcs.lcsEndpoints.ciexyzGreen.ciexyzX);
    double gy = fx2dot30(lcs.lcsEndpoints.ciexyzGreen.ciexyzY);
    double gz = fx2dot30(lcs.lcsEndpoints.ciexyzGreen.ciexyzZ);
    double bx = fx2dot30(lcs.lcsEndpoints.ciexyzBlue.ciexyzX);
    double by = fx2dot30(lcs.lcsEndpoints.ciexyzBlue.ciexyzY);
    double bz = fx2dot30(lcs.lcsEndpoints.ciexyzBlue.ciexyzZ);
    double sum = fabs(rx) + fabs(ry) + fabs(rz) + fabs(gx) + fabs(gy) + fabs(gz) + fabs(bx) + fabs(by) + fabs(bz);
    if (sum < 0.01) return false;
    mat[0][0] = rx; mat[0][1] = gx; mat[0][2] = bx;
    mat[1][0] = ry; mat[1][1] = gy; mat[1][2] = by;
    mat[2][0] = rz; mat[2][1] = gz; mat[2][2] = bz;
    gam[0] = gamma_from_lcs(lcs.lcsGammaRed);
    gam[1] = gamma_from_lcs(lcs.lcsGammaGreen);
    gam[2] = gamma_from_lcs(lcs.lcsGammaBlue);
    return true;
}

/* ---- Helper: CIE XYZ (D65) -> linear sRGB ---- */
void xyz_to_linear_srgb(double X, double Y, double Z, double *r, double *g, double *b)
{
    *r =  3.2406 * X - 1.5372 * Y - 0.4986 * Z;
    *g = -0.9689 * X + 1.8758 * Y + 0.0415 * Z;
    *b =  0.0557 * X - 0.2040 * Y + 1.0570 * Z;
}

/* Precomputed linear->sRGB8 LUT with exact double thresholds (0 LSB error, 0 per-pixel pow()) */
struct IcmSrgb8Lut {
    BYTE approx[4096];
    double thresh[257];
    static inline double bits_to_d(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
    static inline uint64_t d_to_bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
    static inline BYTE ref(double c)
    {
        double s = (c <= 0.0031308) ? (12.92 * c) : (1.055 * pow(c, 1.0 / 2.4) - 0.055);
        int v = (int)lround(s * 255.0);
        return (BYTE)(v < 0 ? 0 : v > 255 ? 255 : v);
    }
    IcmSrgb8Lut()
    {
        for (unsigned i = 0; i < 4096; i++) approx[i] = ref((double)i / 4095.0);
        thresh[0] = 0.0; thresh[256] = 2.0;
        uint64_t lo_all = d_to_bits(0.0), hi_all = d_to_bits(1.0);
        for (unsigned k = 1; k < 256; k++) {
            uint64_t lo = lo_all, hi = hi_all;
            while (lo < hi) {
                uint64_t mid = lo + ((hi - lo) >> 1);
                if (ref(bits_to_d(mid)) >= k) hi = mid; else lo = mid + 1;
            }
            thresh[k] = bits_to_d(lo);
            lo_all = lo;
        }
    }
};
static const IcmSrgb8Lut *g_icm_srgb8_lut = nullptr;
static pthread_once_t g_icm_srgb8_lut_once = PTHREAD_ONCE_INIT;
static void icm_srgb8_lut_init()
{
    alignas(IcmSrgb8Lut) static unsigned char storage[sizeof(IcmSrgb8Lut)];
    __atomic_store_n(&g_icm_srgb8_lut, new (storage) IcmSrgb8Lut, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static const IcmSrgb8Lut *icm_srgb8_lut_slow()
{
    pthread_once(&g_icm_srgb8_lut_once, icm_srgb8_lut_init);
    return __atomic_load_n(&g_icm_srgb8_lut, __ATOMIC_ACQUIRE);
}
static inline const IcmSrgb8Lut &icm_srgb8_lut()
{
    const IcmSrgb8Lut *p = __atomic_load_n(&g_icm_srgb8_lut, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *icm_srgb8_lut_slow();
}
static inline BYTE linear_to_srgb8_with_lut(double c, const IcmSrgb8Lut &lut)
{
    if (!(c > 0.0)) return 0;
    if (c >= 1.0) return 255;
    if (c <= 0.0031308) {
        int v = (int)lround((12.92 * c) * 255.0);
        return (BYTE)(v < 0 ? 0 : v > 255 ? 255 : v);
    }
    BYTE v = lut.approx[(unsigned)(c * 4095.0)];
    if (c >= lut.thresh[v + 1]) v++;
    else if (c < lut.thresh[v]) v--;
    return v;
}
/* Lazy per-channel gamma LUT: avoids per-pixel pow() on large loops without wasting 768 pow() on 1-pixel calls */
struct GammaLut256 {
    double g[3];
    uint64_t seen[3][4] = {};
    double val[3][256];
    explicit GammaLut256(const double gam[3]) : g{ gam[0], gam[1], gam[2] } {}
    inline double get(int ch, BYTE b)
    {
        int slot = (ch == 1 && g[1] == g[0]) ? 0 : (ch == 2 && g[2] == g[0]) ? 0 : (ch == 2 && g[2] == g[1]) ? 1 : ch;
        uint64_t bit = 1ULL << (b & 63u);
        if (!(seen[slot][b >> 6] & bit)) {
            val[slot][b] = pow(b / 255.0, g[slot]);
            seen[slot][b >> 6] |= bit;
        }
        return val[slot][b];
    }
};

} // namespace

/* ============================================================================
 * 1. ICM / Color Management (6 exports: 3 DOC, 3 undoc)
 * ============================================================================ */

static WINAPI BOOL tt_CheckColorsInGamut(HDC hdc, const void *lpRGBTriple, void *dlpBuffer, DWORD nCount)
{
    {
        gdi_shared_guard_ms g;
        if (!(g ? gdi_get_shared(hdc, G_DC) : gdi_get_locked_raw(hdc, G_DC))) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    if (!lpRGBTriple || !dlpBuffer) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (nCount == 0) return TRUE;

    size_t in_bytes = 0;
    if (!tt::checked_mul((size_t)nCount, sizeof(RGBTRIPLE_GDI_), &in_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(lpRGBTriple, in_bytes, &pst) ||
        !tt_probe_write_range(dlpBuffer, (size_t)nCount, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }

    LOGCOLORSPACEW_GDI_ lcs = {};
    double mat[3][3] = {};
    double gam[3] = { 2.2, 2.2, 2.2 };
    bool calibrated = query_dc_color_space(hdc, &lcs) && lcs_has_calibrated_matrix(lcs, mat, gam);

    const RGBTRIPLE_GDI_ *src = (const RGBTRIPLE_GDI_ *)lpRGBTriple;
    BYTE *dst = (BYTE *)dlpBuffer;

    if (!calibrated) {
        memset(dst, 0 /* CM_IN_GAMUT */, (size_t)nCount);
        return TRUE;
    }

    GammaLut256 glut(gam);
    for (DWORD i = 0; i < nCount; i++) {
        RGBTRIPLE_GDI_ px;
        memcpy(&px, &src[i], sizeof px);
        double lr = glut.get(0, px.rgbtRed);
        double lg = glut.get(1, px.rgbtGreen);
        double lb = glut.get(2, px.rgbtBlue);
        double X = mat[0][0] * lr + mat[0][1] * lg + mat[0][2] * lb;
        double Y = mat[1][0] * lr + mat[1][1] * lg + mat[1][2] * lb;
        double Z = mat[2][0] * lr + mat[2][1] * lg + mat[2][2] * lb;
        double sr, sg, sb;
        xyz_to_linear_srgb(X, Y, Z, &sr, &sg, &sb);
        double ex = 0.0;
        double vals[3] = { sr, sg, sb };
        for (double v : vals) {
            if (v < -0.005) ex = std::max(ex, -v);
            else if (v > 1.005) ex = std::max(ex, v - 1.0);
        }
        if (ex <= 0.0) {
            dst[i] = 0; /* CM_IN_GAMUT */
        } else {
            int d = (int)ceil(ex * 255.0);
            dst[i] = (BYTE)(d < 1 ? 1 : d > 255 ? 255 : d);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_ColorCorrectPalette(HDC hdc, HGDIOBJ hPal, DWORD deFirst, DWORD num)
{
    int16_t color_adj[12] = {};
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        gdi_palette *pal = static_cast<gdi_palette *>(gdi_get(hPal, G_PAL));
        if (!dc || !pal) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (pal->stock) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        size_t end = 0;
        if (!tt::checked_add((size_t)deFirst, (size_t)num, &end) || end > pal->entries.size()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        memcpy(color_adj, dc->color_adj, sizeof color_adj);
    }
    if (num == 0) return TRUE;

    LOGCOLORSPACEW_GDI_ lcs = {};
    double mat[3][3] = {};
    double gam[3] = { 2.2, 2.2, 2.2 };
    bool calibrated = query_dc_color_space(hdc, &lcs) && lcs_has_calibrated_matrix(lcs, mat, gam);
    bool adj_non_identity = (color_adj[9] != 0 /* brightness */ || color_adj[8] != 0 /* contrast */);

    if (!calibrated && !adj_non_identity) return TRUE;

    gdi_guard g;
    gdi_palette *pal = static_cast<gdi_palette *>(gdi_get(hPal, G_PAL));
    if (!pal || pal->stock) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    size_t end = 0;
    if (!tt::checked_add((size_t)deFirst, (size_t)num, &end) || end > pal->entries.size()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    double bright = (double)color_adj[9] / 100.0;
    double contrast = 1.0 + (double)color_adj[8] / 100.0;
    GammaLut256 glut(gam);
    const IcmSrgb8Lut *srgb_lut = calibrated ? &icm_srgb8_lut() : nullptr;
    for (size_t i = deFirst; i < end; i++) {
        uint32_t e = pal->entries[i];
        BYTE r = (BYTE)(e & 0xFFu);
        BYTE gr = (BYTE)((e >> 8) & 0xFFu);
        BYTE b = (BYTE)((e >> 16) & 0xFFu);
        uint32_t flags = e & 0xFF000000u;
        if (calibrated) {
            double lr = glut.get(0, r);
            double lg = glut.get(1, gr);
            double lb = glut.get(2, b);
            double X = mat[0][0] * lr + mat[0][1] * lg + mat[0][2] * lb;
            double Y = mat[1][0] * lr + mat[1][1] * lg + mat[1][2] * lb;
            double Z = mat[2][0] * lr + mat[2][1] * lg + mat[2][2] * lb;
            double sr, sg, sb;
            xyz_to_linear_srgb(X, Y, Z, &sr, &sg, &sb);
            r = linear_to_srgb8_with_lut(sr, *srgb_lut);
            gr = linear_to_srgb8_with_lut(sg, *srgb_lut);
            b = linear_to_srgb8_with_lut(sb, *srgb_lut);
        }
        if (adj_non_identity) {
            auto adj_ch = [&](BYTE c) -> BYTE {
                double v = ((c / 255.0) - 0.5) * contrast + 0.5 + bright * 0.5;
                int iv = (int)lround(v * 255.0);
                return (BYTE)(iv < 0 ? 0 : iv > 255 ? 255 : iv);
            };
            r = adj_ch(r);
            gr = adj_ch(gr);
            b = adj_ch(b);
        }
        pal->entries[i] = flags | (uint32_t)r | ((uint32_t)gr << 8) | ((uint32_t)b << 16);
    }
    return TRUE;
}

static WINAPI BOOL tt_ColorMatchToTarget(HDC hdc, HDC hdcTarget, DWORD action)
{
    const gdi_obj *dc_obj = nullptr;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        dc_obj = dc;
        if (action == 1u /* CS_ENABLE */) {
            if (!hdcTarget || !gdi_get_dc(hdcTarget)) {
                tt_set_last_error(hdcTarget ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER);
                return FALSE;
            }
        } else if (action == 2u /* CS_DISABLE */ || action == 3u /* CS_DELETE_TRANSFORM */) {
            if (hdcTarget && !gdi_get_dc(hdcTarget)) {
                tt_set_last_error(ERROR_INVALID_HANDLE);
                return FALSE;
            }
        } else {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    prune_stale_gdi_map(g_dc_color_match, g_dc_color_match_prune_at, G_DC);
    tt::SysvScopedLock l(g_opm_icm_lock);
    if (action == 1u) {
        if (!g_dc_color_match.count(hdc) && !tt::try_hash_insert_probe(g_dc_color_match)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_dc_color_match[hdc] = { dc_obj, hdcTarget, true };
        __atomic_store_n(&g_opm_has_dc, 1u, __ATOMIC_RELEASE);
    } else if (action == 2u) {
        auto it = g_dc_color_match.find(hdc);
        if (it != g_dc_color_match.end() && it->second.obj == dc_obj) it->second.enabled = false;
    } else {
        g_dc_color_match.erase(hdc);
    }
    return TRUE;
}

static WINAPI HANDLE tt_LoadImageColorMatcherW(LPCWSTR lpszDllName)
{
    size_t len = 0, bytes = 0;
    if (!lpszDllName || !tt_peek_len(lpszDllName, &len) || len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::u16string name;
    if (!tt_probe_try_resize_str(name, len) || !tt::checked_mul(len, sizeof(WCHAR), &bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (!tt_peek_copy(&name[0], lpszDllName, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return load_icm_matcher_impl(std::move(name));
}

static WINAPI HANDLE tt_LoadImageColorMatcherA(LPCSTR lpszDllName)
{
    size_t len = 0;
    if (!lpszDllName || !tt_peek_len(lpszDllName, &len) || len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::string aname;
    if (!tt_probe_try_resize_str(aname, len)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (!tt_peek_copy(&aname[0], lpszDllName, len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    static void *slot;
    auto fn = cached_fn<m2w_t>(&slot, "kernel32", "MultiByteToWideChar");
    if (!fn || len > (size_t)INT_MAX) {
        tt_set_last_error(len > (size_t)INT_MAX ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    int n = fn(0, 0, aname.data(), (int)len, nullptr, 0);
    if (n <= 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::u16string w;
    if (!tt_probe_try_resize_str(w, (size_t)n)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (fn(0, 0, aname.data(), (int)len, (WCHAR *)&w[0], n) <= 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return load_icm_matcher_impl(std::move(w));
}

static WINAPI BOOL tt_FreeImageColorMatcher(HANDLE hcm)
{
    if (!hcm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt_object *o = tt_handle_get(hcm, TT_OBJ_CUSTOM);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (o->u.custom.kind != TT_ICM_MATCHER_KIND_) {
        tt_object_release(o);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool closed = tt_handle_close_if(hcm, o);
    tt_object_release(o);
    if (!closed) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * 2. OPM / COPP / HDCP Certificates (13 exports: 2 DOC, 11 undoc)
 * Wayland exposes no hardware HDCP/OPM channel; validate all parameters,
 * device names, and buffer probes, and honestly report
 * STATUS_GRAPHICS_{OPM,COPP,UAB}_NOT_SUPPORTED (never faking HDCP).
 * ============================================================================ */

static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_GetSuggestedOPMProtectedOutputArraySize(const UNICODE_STRING *pstrDeviceName,
                                                                  DWORD *pdwSuggestedOPMProtectedOutputArraySize)
{
    if (!pdwSuggestedOPMProtectedOutputArraySize) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pdwSuggestedOPMProtectedOutputArraySize, sizeof(DWORD), &pst)) return pst;
    DWORD zero = 0;
    memcpy(pdwSuggestedOPMProtectedOutputArraySize, &zero, sizeof zero);

    int mon = 0;
    if (!resolve_display_device(pstrDeviceName, &mon, &pst)) return pst;
    DWORD one = 1;
    memcpy(pdwSuggestedOPMProtectedOutputArraySize, &one, sizeof one);
    return ST_SUCCESS_;
}

static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_CreateOPMProtectedOutputs(const UNICODE_STRING *pstrDeviceName, DWORD vos,
                                                    DWORD dwOPMProtectedOutputArraySize,
                                                    DWORD *pdwNumOPMProtectedOutputsInArray,
                                                    HANDLE *pohOPMProtectedOutputArray)
{
    if (!pdwNumOPMProtectedOutputsInArray) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pdwNumOPMProtectedOutputsInArray, sizeof(DWORD), &pst)) return pst;
    DWORD zero = 0;
    memcpy(pdwNumOPMProtectedOutputsInArray, &zero, sizeof zero);

    if (vos > 2u) return ST_INVALID_PARAMETER_;

    int mon = 0;
    if (!resolve_display_device(pstrDeviceName, &mon, &pst)) return pst;

    if (dwOPMProtectedOutputArraySize == 0) return ST_GRAPHICS_OPM_PARAMETER_ARRAY_TOO_SMALL_;
    if (!pohOPMProtectedOutputArray) return ST_INVALID_PARAMETER_;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)dwOPMProtectedOutputArraySize, sizeof(HANDLE), &arr_bytes)) {
        return ST_INVALID_PARAMETER_;
    }
    if (!tt_probe_write_range(pohOPMProtectedOutputArray, arr_bytes, &pst)) return pst;

    return vos == 0u ? ST_GRAPHICS_COPP_NOT_SUPPORTED_ : ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

/* Windows 10 gdi32.dll: _CreateOPMProtectedOutput@8 (2 args) */
static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_CreateOPMProtectedOutput(const UNICODE_STRING *pstrDeviceName,
                                                   HANDLE *phProtectedOutput)
{
    if (!phProtectedOutput) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(phProtectedOutput, sizeof(HANDLE), &pst)) return pst;
    HANDLE nil = nullptr;
    memcpy(phProtectedOutput, &nil, sizeof nil);

    int mon = 0;
    if (!resolve_display_device(pstrDeviceName, &mon, &pst)) return pst;

    return ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_DestroyOPMProtectedOutput(HANDLE opoOPMProtectedOutput)
{
    if (!opoOPMProtectedOutput) return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    tt_object *o = tt_handle_get(opoOPMProtectedOutput, TT_OBJ_CUSTOM);
    if (!o) return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    if (o->u.custom.kind != TT_OPM_OUT_KIND_) {
        tt_object_release(o);
        return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    }
    NTSTATUS cst = tt_handle_close_if_nt(opoOPMProtectedOutput, o);
    tt_object_release(o);
    return cst == ST_SUCCESS_ ? ST_SUCCESS_ : ST_GRAPHICS_OPM_INVALID_HANDLE_;
}

static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_GetCertificateSize(const UNICODE_STRING *pstrDeviceName, DWORD ctPVPCertificateType,
                                             ULONG *pulCertificateLength)
{
    if (!pulCertificateLength) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pulCertificateLength, sizeof(ULONG), &pst)) return pst;
    ULONG zero = 0;
    memcpy(pulCertificateLength, &zero, sizeof zero);

    if (ctPVPCertificateType > 2u) return ST_INVALID_PARAMETER_;
    int mon = 0;
    if (!resolve_display_device(pstrDeviceName, &mon, &pst)) return pst;

    return ctPVPCertificateType == 1u ? ST_GRAPHICS_COPP_NOT_SUPPORTED_
         : ctPVPCertificateType == 2u ? ST_GRAPHICS_UAB_NOT_SUPPORTED_
                                      : ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_GetCertificate(const UNICODE_STRING *pstrDeviceName, DWORD ctPVPCertificateType,
                                         BYTE *pbCertificate, ULONG ulCertificateLength)
{
    if (ctPVPCertificateType > 2u) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    int mon = 0;
    if (!resolve_display_device(pstrDeviceName, &mon, &pst)) return pst;

    if (ulCertificateLength > 0) {
        if (!pbCertificate) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(pbCertificate, ulCertificateLength, &pst)) return pst;
    }
    return ctPVPCertificateType == 1u ? ST_GRAPHICS_COPP_NOT_SUPPORTED_
         : ctPVPCertificateType == 2u ? ST_GRAPHICS_UAB_NOT_SUPPORTED_
                                      : ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_GetCertificateSizeByHandle(HANDLE hProtectedOutput, DWORD ctPVPCertificateType,
                                                     ULONG *pulCertificateLength)
{
    if (!pulCertificateLength) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pulCertificateLength, sizeof(ULONG), &pst)) return pst;
    ULONG zero = 0;
    memcpy(pulCertificateLength, &zero, sizeof zero);

    if (ctPVPCertificateType > 2u) return ST_INVALID_PARAMETER_;
    if (!is_valid_opm_handle(hProtectedOutput)) return ST_GRAPHICS_OPM_INVALID_HANDLE_;

    return ctPVPCertificateType == 1u ? ST_GRAPHICS_COPP_NOT_SUPPORTED_
         : ctPVPCertificateType == 2u ? ST_GRAPHICS_UAB_NOT_SUPPORTED_
                                      : ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_GetCertificateByHandle(HANDLE hProtectedOutput, DWORD ctPVPCertificateType,
                                                 BYTE *pbCertificate, ULONG ulCertificateLength)
{
    if (ctPVPCertificateType > 2u) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (ulCertificateLength > 0) {
        if (!pbCertificate) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(pbCertificate, ulCertificateLength, &pst)) return pst;
    }
    if (!is_valid_opm_handle(hProtectedOutput)) return ST_GRAPHICS_OPM_INVALID_HANDLE_;

    return ctPVPCertificateType == 1u ? ST_GRAPHICS_COPP_NOT_SUPPORTED_
         : ctPVPCertificateType == 2u ? ST_GRAPHICS_UAB_NOT_SUPPORTED_
                                      : ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_GetOPMRandomNumber(HANDLE opoOPMProtectedOutput, void *prnRandomNumber)
{
    if (!prnRandomNumber) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(prnRandomNumber, OPM_RANDOM_NUMBER_BYTES_, &pst)) return pst;
    if (!is_valid_opm_handle(opoOPMProtectedOutput)) return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    return ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_SetOPMSigningKeyAndSequenceNumbers(HANDLE opoOPMProtectedOutput,
                                                             const void *pParameters)
{
    if (!pParameters) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pParameters, OPM_ENCRYPTED_INIT_PARAMS_BYTES_, &pst)) return pst;
    if (!is_valid_opm_handle(opoOPMProtectedOutput)) return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    return ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_ConfigureOPMProtectedOutput(HANDLE opoOPMProtectedOutput,
                                                      const void *pParameters,
                                                      ULONG ulAdditionalParametersSize,
                                                      const BYTE *pbAdditionalParameters)
{
    if (!pParameters) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pParameters, OPM_CONFIGURE_PARAMS_BYTES_, &pst)) return pst;
    if (ulAdditionalParametersSize > 0) {
        if (!pbAdditionalParameters) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(pbAdditionalParameters, ulAdditionalParametersSize, &pst)) return pst;
    }
    if (!is_valid_opm_handle(opoOPMProtectedOutput)) return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    return ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_GetOPMInformation(HANDLE opoOPMProtectedOutput,
                                            const void *pParameters,
                                            void *pRequestedInformation)
{
    if (!pParameters || !pRequestedInformation) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pParameters, OPM_GET_INFO_PARAMS_BYTES_, &pst)) return pst;
    if (!tt_probe_write_range(pRequestedInformation, OPM_REQUESTED_INFO_BYTES_, &pst)) return pst;
    if (!is_valid_opm_handle(opoOPMProtectedOutput)) return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    return ST_GRAPHICS_OPM_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_GetCOPPCompatibleOPMInformation(HANDLE opoOPMProtectedOutput,
                                                          const void *pParameters,
                                                          void *pRequestedInformation)
{
    if (!pParameters || !pRequestedInformation) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pParameters, OPM_COPP_GET_INFO_PARAMS_BYTES_, &pst)) return pst;
    if (!tt_probe_write_range(pRequestedInformation, OPM_REQUESTED_INFO_BYTES_, &pst)) return pst;
    if (!is_valid_opm_handle(opoOPMProtectedOutput)) return ST_GRAPHICS_OPM_INVALID_HANDLE_;
    return ST_GRAPHICS_COPP_NOT_SUPPORTED_;
}

/* ============================================================================
 * 3. Physical Monitors (5 exports)
 * ============================================================================ */

static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_GetNumberOfPhysicalMonitors(const UNICODE_STRING *pstrDeviceName,
                                                      DWORD *pdwNumberOfPhysicalMonitors)
{
    if (!pdwNumberOfPhysicalMonitors) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pdwNumberOfPhysicalMonitors, sizeof(DWORD), &pst)) return pst;
    DWORD zero = 0;
    memcpy(pdwNumberOfPhysicalMonitors, &zero, sizeof zero);

    int mon = 0;
    if (!resolve_display_device(pstrDeviceName, &mon, &pst)) return pst;

    DWORD one = 1;
    memcpy(pdwNumberOfPhysicalMonitors, &one, sizeof one);
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_GetPhysicalMonitors(const UNICODE_STRING *pstrDeviceName,
                                              DWORD dwPhysicalMonitorArraySize,
                                              DWORD *pdwNumPhysicalMonitorHandlesInArray,
                                              HANDLE *phPhysicalMonitorArray)
{
    if (!pdwNumPhysicalMonitorHandlesInArray) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pdwNumPhysicalMonitorHandlesInArray, sizeof(DWORD), &pst)) return pst;
    DWORD zero = 0;
    if (!tt_poke_copy(pdwNumPhysicalMonitorHandlesInArray, &zero, sizeof zero)) return ST_ACCESS_VIOLATION_;

    int mon = 0;
    if (!resolve_display_device(pstrDeviceName, &mon, &pst)) return pst;

    if (dwPhysicalMonitorArraySize == 0) return ST_BUFFER_TOO_SMALL_;
    if (!phPhysicalMonitorArray) return ST_INVALID_PARAMETER_;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)dwPhysicalMonitorArraySize, sizeof(HANDLE), &arr_bytes)) {
        return ST_INVALID_PARAMETER_;
    }
    if (!tt_probe_write_range(phPhysicalMonitorArray, arr_bytes, &pst)) return pst;

    tt::Ref hold;
    HANDLE h = alloc_phys_mon_handle(mon, &hold);
    if (!h) return ST_NO_MEMORY_;

    DWORD one = 1;
    if (!tt_poke_copy(phPhysicalMonitorArray, &h, sizeof h) ||
        !tt_poke_copy(pdwNumPhysicalMonitorHandlesInArray, &one, sizeof one)) {
        tt_handle_close_if(h, hold.get());
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_GetPhysicalMonitorDescription(HANDLE hMonitor,
                                                        DWORD dwPhysicalMonitorDescriptionSizeInChars,
                                                        LPWSTR szPhysicalMonitorDescription)
{
    /* Probe output buffer before handle lookup (consistent with NtGdi* probe-before-handle). */
    if (dwPhysicalMonitorDescriptionSizeInChars == 0) return ST_BUFFER_TOO_SMALL_;
    if (!szPhysicalMonitorDescription) return ST_INVALID_PARAMETER_;
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)dwPhysicalMonitorDescriptionSizeInChars, sizeof(WCHAR), &out_bytes)) {
        return ST_INVALID_PARAMETER_;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(szPhysicalMonitorDescription, out_bytes, &pst)) return pst;

    if (!hMonitor) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    tt_object *o = tt_handle_get(hMonitor, TT_OBJ_CUSTOM);
    if (!o) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    if (o->u.custom.kind != TT_PHYS_MON_KIND_ || !o->u.custom.data) {
        tt_object_release(o);
        return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    }
    std::u16string desc = static_cast<const phys_mon_data *>(o->u.custom.data)->description;
    tt_object_release(o);

    size_t need = desc.size() + 1;
    if (dwPhysicalMonitorDescriptionSizeInChars < need) return ST_BUFFER_TOO_SMALL_;
    if (!desc.empty()) memcpy(szPhysicalMonitorDescription, desc.data(), desc.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(szPhysicalMonitorDescription + desc.size(), &nul, sizeof nul);
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_DestroyPhysicalMonitorInternal(HANDLE hMonitor)
{
    if (!hMonitor) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    tt_object *o = tt_handle_get(hMonitor, TT_OBJ_CUSTOM);
    if (!o) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    if (o->u.custom.kind != TT_PHYS_MON_KIND_) {
        tt_object_release(o);
        return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    }
    NTSTATUS cst = tt_handle_close_if_nt(hMonitor, o);
    tt_object_release(o);
    return cst == ST_SUCCESS_ ? ST_SUCCESS_ : ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
}

static WINAPI NTSTATUS tt_GetPhysicalMonitorFromTargetInternal(const LUID_GDI_ *pAdapterLuid,
                                                               DWORD dwTargetId,
                                                               DWORD dwFlags,
                                                               HANDLE *phPhysicalMonitor)
{
    (void)dwFlags;
    if (!pAdapterLuid || !phPhysicalMonitor) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    LUID_GDI_ luid = {};
    if (!tt_probe_read_val(pAdapterLuid, &luid, &pst)) return pst;
    if (!tt_probe_write_range(phPhysicalMonitor, sizeof(HANDLE), &pst)) return pst;
    HANDLE nil = nullptr;
    if (!tt_poke_copy(phPhysicalMonitor, &nil, sizeof nil)) return ST_ACCESS_VIOLATION_;

    tt_display_adapter a = {};
    tt_display_adapter_info(&a);
    if (luid.LowPart != a.luid_low || luid.HighPart != a.luid_high) {
        return ST_GRAPHICS_INVALID_DISPLAY_ADAPTER_;
    }
    int mon_cnt = tt_wl_monitor_count();
    if (mon_cnt <= 0 || dwTargetId >= (DWORD)mon_cnt) {
        return ST_GRAPHICS_MONITOR_NOT_CONNECTED_;
    }
    tt::Ref hold;
    HANDLE h = alloc_phys_mon_handle((int)dwTargetId, &hold);
    if (!h) return ST_NO_MEMORY_;
    if (!tt_poke_copy(phPhysicalMonitor, &h, sizeof h)) {
        tt_handle_close_if(h, hold.get());
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

/* ============================================================================
 * 4. DX / DWM Surface Rendering & Session DIBs (6 exports)
 * ============================================================================ */

static HGDIOBJ create_dx_surface_bitmap_common(HDC hdc, UINT uiWidth, UINT uiHeight,
                                               DWORD Format, DWORD SubResourceIndex,
                                               DWORD Flags, HANDLE hDxSharedSurface)
{
    if (uiWidth == 0 || uiHeight == 0 || uiWidth > 0x7FFFFFFu || uiHeight > 0x7FFFFFFu ||
        Format >= 0x10000u || SubResourceIndex >= 64u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    ensure_stock();
    HGDIOBJ hb = nullptr;
    const gdi_obj *bm_obj = nullptr;
    {
        gdi_guard g;
        if (hdc && !gdi_get_dc(hdc)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        gdi_bitmap *b = new_bitmap((int)uiWidth, (int)uiHeight, 32);
        if (!b) return nullptr;   /* new_bitmap sets ERROR_INVALID_PARAMETER or ERROR_NOT_ENOUGH_MEMORY */
        hb = gdi_add(b);
        if (!hb) return nullptr;   /* gdi_add freed b, ERROR_NOT_ENOUGH_MEMORY */
        bm_obj = b;
    }
    prune_stale_gdi_map(g_dx_surface_bitmaps, g_dx_surface_bitmaps_prune_at, G_BITMAP);
    {
        tt::SysvScopedLock l(g_opm_icm_lock);
        if (!g_dx_surface_bitmaps.count(hb) && !tt::try_hash_insert_probe(g_dx_surface_bitmaps)) {
            l.unlock();
            typedef BOOL (WINAPI *del_t)(HGDIOBJ);
            static void *del_slot;
            if (auto pDel = cached_fn<del_t>(&del_slot, "gdi32", "DeleteObject")) pDel(hb);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        g_bitmap_dpi_scale.erase(hb);
        g_dx_surface_bitmaps[hb] = { bm_obj, Format, SubResourceIndex, Flags, hDxSharedSurface, false };
        __atomic_store_n(&g_opm_has_obj, 1u, __ATOMIC_RELEASE);
    }
    return hb;
}

static WINAPI HGDIOBJ tt_CreateBitmapFromDxSurface(HDC hdc, UINT uiWidth, UINT uiHeight,
                                                   DWORD Format, HANDLE hDxSharedSurface)
{
    return create_dx_surface_bitmap_common(hdc, uiWidth, uiHeight, Format, 0, 0, hDxSharedSurface);
}

static WINAPI HGDIOBJ tt_CreateBitmapFromDxSurface2(HDC hdc, UINT uiWidth, UINT uiHeight,
                                                    DWORD Format, DWORD SubResourceIndex,
                                                    DWORD Flags, HANDLE hDxSharedSurface)
{
    return create_dx_surface_bitmap_common(hdc, uiWidth, uiHeight, Format, SubResourceIndex, Flags, hDxSharedSurface);
}

/* Windows 10 gdi32.dll: _BeginGdiRendering@12 (3 args) */
static WINAPI BOOL tt_BeginGdiRendering(HGDIOBJ hbm, BOOL bDiscard, ULONG_PTR reserved)
{
    (void)reserved;
    if (!hbm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const gdi_obj *bm_obj = nullptr;
    {
        gdi_guard g;
        bm_obj = gdi_get(hbm, G_BITMAP);
        if (!bm_obj) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    prune_stale_gdi_map(g_dx_surface_bitmaps, g_dx_surface_bitmaps_prune_at, G_BITMAP);
    {
        tt::ScopedLock l(g_opm_icm_lock);
        if (!g_dx_surface_bitmaps.count(hbm) && !tt::try_hash_insert_probe(g_dx_surface_bitmaps)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        auto &st = g_dx_surface_bitmaps[hbm];
        __atomic_store_n(&g_opm_has_obj, 1u, __ATOMIC_RELEASE);
        if (st.obj != bm_obj) {
            st = {};
            st.obj = bm_obj;
        }
        if (st.in_gdi_render) {
            tt_set_last_error(ERR_INVALID_STATE_);
            return FALSE;
        }
        st.in_gdi_render = true;
    }
    if (bDiscard) {
        gdi_guard g;
        gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hbm, G_BITMAP));
        if (b && b == bm_obj && b->top && b->w > 0 && b->h > 0 && b->stride > 0) {
            for (int y = 0; y < b->h; y++) {
                static const uint8_t zero[4096] = {};   /* poked: a D3DKMT bitmap's memory is the program's */
                for (size_t at = 0; at < (size_t)b->stride; at += sizeof zero)
                    if (!tt_poke_copy(b->top + (long)y * b->pitch + at, zero, std::min(sizeof zero, (size_t)b->stride - at))) break;
            }
        }
    }
    return TRUE;
}

/* Windows 10 gdi32.dll: _EndGdiRendering@16 (4 args) */
static WINAPI BOOL tt_EndGdiRendering(HGDIOBJ hbm, BOOL bDiscard, BOOL *pbDeviceRemoved, ULONG_PTR reserved)
{
    (void)bDiscard;
    (void)reserved;
    if (pbDeviceRemoved) {
        NTSTATUS pst = ST_SUCCESS_;
        if (!tt_probe_write_range(pbDeviceRemoved, sizeof(BOOL), &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return FALSE;
        }
        BOOL not_removed = FALSE;
        memcpy(pbDeviceRemoved, &not_removed, sizeof not_removed);
    }
    if (!hbm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const gdi_obj *bm_obj = nullptr;
    {
        gdi_guard g;
        bm_obj = gdi_get(hbm, G_BITMAP);
        if (!bm_obj) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    tt::ScopedLock l(g_opm_icm_lock);
    auto it = g_dx_surface_bitmaps.find(hbm);
    if (it == g_dx_surface_bitmaps.end() || it->second.obj != bm_obj || !it->second.in_gdi_render) {
        tt_set_last_error(ERR_INVALID_STATE_);
        return FALSE;
    }
    it->second.in_gdi_render = false;
    return TRUE;
}

/* Windows 10 gdi32.dll: _CreateSessionMappedDIBSection@20 (5 args) */
static WINAPI HGDIOBJ tt_CreateSessionMappedDIBSection(HDC hdc, HANDLE hSection, DWORD dwOffset,
                                                       const BIH *pbmi, UINT iUsage)
{
    if (!pbmi || iUsage > 1u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::vector<uint8_t> snap;
    bool is_core = false;
    LONG w = 0, h = 0;
    WORD bpp = 0;
    DWORD comp = 0, szimg = 0, err = ERROR_INVALID_PARAMETER;
    if (!probe_and_snapshot_bmi(pbmi, iUsage, snap, &is_core, &w, &h, &bpp, &comp, &szimg, &err)) {
        tt_set_last_error(err);
        return nullptr;
    }
    typedef HGDIOBJ (WINAPI *cds_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    static void *slot;
    auto pCds = cached_fn<cds_t>(&slot, "gdi32", "CreateDIBSection");
    if (!pCds) return nullptr;
    void *bits = nullptr;
    HGDIOBJ hbm = pCds(hdc, snap.data(), iUsage, &bits, hSection, dwOffset);
    if (hbm) {
        tt::SysvScopedLock l(g_opm_icm_lock);
        g_bitmap_dpi_scale.erase(hbm);
        g_dx_surface_bitmaps.erase(hbm);
    }
    return hbm;
}

static WINAPI BOOL tt_DwmCreatedBitmapRemotingOutput(void)
{
    __atomic_add_fetch(&g_dwm_remoting_outputs, 1u, __ATOMIC_RELAXED);
    return TRUE;
}

/* ============================================================================
 * 5. DPI Scaling, Bitmap/Brush Attributes, PolyPatBlt, SetLayoutWidth (15)
 * ============================================================================ */

static WINAPI HGDIOBJ tt_SetBitmapAttributes(HGDIOBJ hbm, DWORD dwFlags)
{
    if (!hbm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & ~1u /* SC_BB_STOCKOBJ */) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    ensure_stock();
    gdi_guard g;
    gdi_obj *o = gdi_get(hbm, G_BITMAP);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & 1u) && !o->stock) {
        {
            tt::SysvScopedLock l(g_opm_icm_lock);
            if (g_user_stock_objs.find(o->handle) == g_user_stock_objs.end()) {
                if (!tt::try_hash_insert_probe(g_user_stock_objs)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                g_user_stock_objs.insert(o->handle);
            }
            __atomic_store_n(&g_opm_has_obj, 1u, __ATOMIC_RELEASE);
        }
        o->stock = true;
    }
    return hbm;
}

static WINAPI HGDIOBJ tt_ClearBitmapAttributes(HGDIOBJ hbm, DWORD dwFlags)
{
    if (!hbm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & ~1u /* SC_BB_STOCKOBJ */) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    ensure_stock();
    gdi_guard g;
    gdi_obj *o = gdi_get(hbm, G_BITMAP);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & 1u) && o->stock) {
        bool user_owned = false;
        {
            tt::SysvScopedLock l(g_opm_icm_lock);
            user_owned = (g_user_stock_objs.erase(o->handle) != 0);
            if (g_bitmap_dpi_scale.empty() && g_dx_surface_bitmaps.empty() && g_user_stock_objs.empty())
                __atomic_store_n(&g_opm_has_obj, 0u, __ATOMIC_RELEASE);
        }
        if (!user_owned) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return nullptr;
        }
        o->stock = false;
    }
    return hbm;
}

static WINAPI TT_NOSP DWORD tt_GetBitmapAttributes(HGDIOBJ hbm)
{
    if (!hbm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    gdi_shared_guard_ms g;
    gdi_obj *o = g ? gdi_get_shared(hbm, G_BITMAP) : gdi_get_locked_raw(hbm, G_BITMAP);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return o->stock ? 1u /* SC_BB_STOCKOBJ */ : 0u;
}

static WINAPI HGDIOBJ tt_SetBrushAttributes(HGDIOBJ hbr, DWORD dwFlags)
{
    if (!hbr) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & ~1u /* SC_BB_STOCKOBJ */) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    ensure_stock();
    gdi_guard g;
    gdi_obj *o = gdi_get(hbr, G_BRUSH);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & 1u) && !o->stock) {
        {
            tt::SysvScopedLock l(g_opm_icm_lock);
            if (g_user_stock_objs.find(o->handle) == g_user_stock_objs.end()) {
                if (!tt::try_hash_insert_probe(g_user_stock_objs)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                g_user_stock_objs.insert(o->handle);
            }
            __atomic_store_n(&g_opm_has_obj, 1u, __ATOMIC_RELEASE);
        }
        o->stock = true;
    }
    return hbr;
}

static WINAPI HGDIOBJ tt_ClearBrushAttributes(HGDIOBJ hbr, DWORD dwFlags)
{
    if (!hbr) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & ~1u /* SC_BB_STOCKOBJ */) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    ensure_stock();
    gdi_guard g;
    gdi_obj *o = gdi_get(hbr, G_BRUSH);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if ((dwFlags & 1u) && o->stock) {
        bool user_owned = false;
        {
            tt::SysvScopedLock l(g_opm_icm_lock);
            user_owned = (g_user_stock_objs.erase(o->handle) != 0);
            if (g_bitmap_dpi_scale.empty() && g_dx_surface_bitmaps.empty() && g_user_stock_objs.empty())
                __atomic_store_n(&g_opm_has_obj, 0u, __ATOMIC_RELEASE);
        }
        if (!user_owned) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return nullptr;
        }
        o->stock = false;
    }
    return hbr;
}

static WINAPI TT_NOSP DWORD tt_GetBrushAttributes(HGDIOBJ hbr)
{
    if (!hbr) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    gdi_shared_guard_ms g;
    gdi_obj *o = g ? gdi_get_shared(hbr, G_BRUSH) : gdi_get_locked_raw(hbr, G_BRUSH);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return o->stock ? 1u /* SC_BB_STOCKOBJ */ : 0u;
}

static WINAPI UINT tt_GetDCDpiScaleValue(HDC hdc)
{
    UINT scale = query_dc_dpi_scale(hdc);
    if (scale == 0) tt_set_last_error(ERROR_INVALID_HANDLE);
    return scale;
}

static WINAPI UINT tt_GetBitmapDpiScaleValue(HGDIOBJ hbm)
{
    if (!hbm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    const gdi_obj *bm_obj = nullptr;
    {
        gdi_shared_guard_ms g;
        bm_obj = g ? gdi_get_shared(hbm, G_BITMAP) : gdi_get_locked_raw(hbm, G_BITMAP);
        if (!bm_obj) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
    }
    tt::ScopedLock l(g_opm_icm_lock);
    auto it = g_bitmap_dpi_scale.find(hbm);
    if (it != g_bitmap_dpi_scale.end() && it->second.obj == bm_obj && it->second.scale >= 1u) {
        return it->second.scale;
    }
    return 1u;
}

static WINAPI HGDIOBJ tt_CreateScaledCompatibleBitmap(HDC hdc, int cx, int cy, UINT dpiScale)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    UINT eff_scale = (dpiScale == 0) ? query_dc_dpi_scale(hdc) : dpiScale;
    if (eff_scale == 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (cx <= 0 || cy <= 0 || eff_scale > 16u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    int64_t sw = (int64_t)cx * (int64_t)eff_scale;
    int64_t sh = (int64_t)cy * (int64_t)eff_scale;
    if (sw <= 0 || sh <= 0 || sw > 0x7FFFFFF || sh > 0x7FFFFFF) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    typedef HGDIOBJ (WINAPI *ccb_t)(HDC, int, int);
    static void *slot;
    auto pCcb = cached_fn<ccb_t>(&slot, "gdi32", "CreateCompatibleBitmap");
    if (!pCcb) return nullptr;
    HGDIOBJ hbm = pCcb(hdc, (int)sw, (int)sh);
    if (hbm) {
        const gdi_obj *bm_obj = nullptr;
        {
            gdi_guard g;
            bm_obj = gdi_get(hbm, G_BITMAP);
        }
        prune_stale_gdi_map(g_bitmap_dpi_scale, g_bitmap_dpi_scale_prune_at, G_BITMAP);
        bool oom = false;
        {
            tt::SysvScopedLock l(g_opm_icm_lock);
            if (!g_bitmap_dpi_scale.count(hbm) && !tt::try_hash_insert_probe(g_bitmap_dpi_scale)) {
                oom = true;
            } else {
                g_dx_surface_bitmaps.erase(hbm);
                g_bitmap_dpi_scale[hbm] = { bm_obj, eff_scale };
                __atomic_store_n(&g_opm_has_obj, 1u, __ATOMIC_RELEASE);
            }
        }
        if (oom) {
            typedef BOOL (WINAPI *del_t)(HGDIOBJ);
            static void *del_slot;
            if (auto pDel = cached_fn<del_t>(&del_slot, "gdi32", "DeleteObject"))
                pDel(hbm);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
    }
    return hbm;
}

static WINAPI HGDIOBJ tt_CreateDPIScaledDIBSection(HDC hdc, const BIH *pbmi, UINT usage,
                                                   void **ppvBits, HANDLE hSection,
                                                   DWORD offset, UINT dpiScale)
{
    if (ppvBits) {
        NTSTATUS pst = ST_SUCCESS_;
        if (!tt_probe_write_range(ppvBits, sizeof(void *), &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return nullptr;
        }
        void *nil = nullptr;
        if (!tt_poke_copy(ppvBits, &nil, sizeof nil)) {
            tt_set_last_error(ERR_NOACCESS_);
            return nullptr;
        }
    }
    if (!pbmi || usage > 1u || dpiScale > 16u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    UINT eff_scale = dpiScale;
    if (eff_scale == 0) {
        eff_scale = hdc ? query_dc_dpi_scale(hdc) : 1u;
        if (eff_scale == 0) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
    }

    std::vector<uint8_t> snap;
    bool is_core = false;
    LONG w = 0, h = 0;
    WORD bpp = 0;
    DWORD comp = 0, szimg = 0, err = ERROR_INVALID_PARAMETER;
    if (!probe_and_snapshot_bmi(pbmi, usage, snap, &is_core, &w, &h, &bpp, &comp, &szimg, &err)) {
        tt_set_last_error(err);
        return nullptr;
    }

    if (eff_scale > 1u) {
        int64_t sw = (int64_t)w * (int64_t)eff_scale;
        int64_t sh = (int64_t)h * (int64_t)eff_scale;
        int64_t ash = sh < 0 ? -sh : sh;
        int64_t max_dim = is_core ? 65535 : 0x7FFFFFF;
        if (sw <= 0 || sw > max_dim || ash <= 0 || ash > max_dim) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (is_core) {
            WORD nw = (WORD)sw, nh = (WORD)sh;
            memcpy(snap.data() + 4, &nw, sizeof nw);
            memcpy(snap.data() + 6, &nh, sizeof nh);
        } else {
            BIH hdr;
            memcpy(&hdr, snap.data(), sizeof hdr);
            hdr.biWidth = (LONG)sw;
            hdr.biHeight = (LONG)sh;
            hdr.biSizeImage = 0;
            memcpy(snap.data(), &hdr, sizeof hdr);
        }
    }

    typedef HGDIOBJ (WINAPI *cds_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    static void *slot;
    auto pCds = cached_fn<cds_t>(&slot, "gdi32", "CreateDIBSection");
    if (!pCds) return nullptr;
    void *bits_out = nullptr;
    HGDIOBJ hbm = pCds(hdc, snap.data(), usage, &bits_out, hSection, offset);
    if (!hbm) return nullptr;
    if (ppvBits && !tt_poke_copy(ppvBits, &bits_out, sizeof bits_out)) {
        typedef BOOL (WINAPI *del_t)(HGDIOBJ);
        static void *del_slot;
        if (auto pDel = cached_fn<del_t>(&del_slot, "gdi32", "DeleteObject"))
            pDel(hbm);
        tt_set_last_error(ERR_NOACCESS_);
        return nullptr;
    }
    const gdi_obj *bm_obj = nullptr;
    {
        gdi_guard g;
        bm_obj = gdi_get(hbm, G_BITMAP);
    }
    prune_stale_gdi_map(g_bitmap_dpi_scale, g_bitmap_dpi_scale_prune_at, G_BITMAP);
    bool oom = false;
    {
        tt::SysvScopedLock l(g_opm_icm_lock);
        if (!g_bitmap_dpi_scale.count(hbm) && !tt::try_hash_insert_probe(g_bitmap_dpi_scale)) {
            oom = true;
        } else {
            g_dx_surface_bitmaps.erase(hbm);
            g_bitmap_dpi_scale[hbm] = { bm_obj, eff_scale };
            __atomic_store_n(&g_opm_has_obj, 1u, __ATOMIC_RELEASE);
        }
    }
    if (oom) {
        typedef BOOL (WINAPI *del_t)(HGDIOBJ);
        static void *del_slot;
        if (auto pDel = cached_fn<del_t>(&del_slot, "gdi32", "DeleteObject"))
            pDel(hbm);
        if (ppvBits) {
            void *nil = nullptr;
            tt_poke_copy(ppvBits, &nil, sizeof nil);
        }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return hbm;
}

static WINAPI NTSTATUS tt_GetCurrentDpiInfo(HMONITOR hMonitor, void *pDpiInfo)
{
    if (!pDpiInfo || !hMonitor) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pDpiInfo, sizeof(GDI_DPI_INFO_), &pst)) return pst;

    typedef BOOL (WINAPI *gdfm_t)(HMONITOR, UINT, UINT *, UINT *);
    typedef LONG (WINAPI *gsfm_t)(HMONITOR, int *);
    static void *s1, *s2;
    auto pGdfm = cached_fn<gdfm_t>(&s1, "user32", "GetDpiForMonitorInternal");
    auto pGsfm = cached_fn<gsfm_t>(&s2, "user32", "GetScaleFactorForMonitor");
    struct DpiScratch { UINT dx, dy; int sf; };
    tt::GuestScratch<DpiScratch> sc;
    if (!sc) return ST_NO_MEMORY_;
    sc->dx = 96; sc->dy = 96; sc->sf = 100;
    if (!pGdfm || !pGdfm(hMonitor, 0, &sc->dx, &sc->dy)) {
        return ST_INVALID_HANDLE_;
    }
    if (pGsfm) pGsfm(hMonitor, &sc->sf);
    UINT dx = sc->dx;
    int sf = sc->sf < 100 ? 100 : sc->sf;

    GDI_DPI_INFO_ info = {};
    info.relative_scale = 0;
    info.min_relative_scale = -2;
    info.max_relative_scale = 4;
    info.cur_dpi = dx;
    info.scale_factor = (UINT)sf;
    info.min_scale_factor = 100u;
    info.max_scale_factor = 500u;
    info.reserved = 0u;
    memcpy(pDpiInfo, &info, sizeof info);
    return ST_SUCCESS_;
}

static WINAPI BOOL tt_ScaleRgn(HDC hdc, HGDIOBJ hrgn)
{
    UINT scale = query_dc_dpi_scale(hdc);
    if (scale == 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    gdi_guard g;
    gdi_region *r = get_region(hrgn);
    if (!r) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (scale == 1u) return TRUE;

    int n = 0;
    pixman_box32_t *boxes = pixman_region32_rectangles(&r->r, &n);
    if (n <= 0) return TRUE;
    std::vector<pixman_box32_t> scaled((size_t)n);
    auto sat_mul = [scale](int32_t v) -> int32_t {
        int64_t p = (int64_t)v * (int64_t)scale;
        if (p > INT32_MAX) return INT32_MAX;
        if (p < INT32_MIN) return INT32_MIN;
        return (int32_t)p;
    };
    for (int i = 0; i < n; i++) {
        scaled[(size_t)i].x1 = sat_mul(boxes[i].x1);
        scaled[(size_t)i].y1 = sat_mul(boxes[i].y1);
        scaled[(size_t)i].x2 = sat_mul(boxes[i].x2);
        scaled[(size_t)i].y2 = sat_mul(boxes[i].y2);
    }
    pixman_region32_t nr;
    if (!pixman_region32_init_rects(&nr, scaled.data(), n)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    pixman_region32_fini(&r->r);
    r->r = nr;
    return TRUE;
}

static WINAPI BOOL tt_ScaleValues(HDC hdc, LONG *pValues, UINT cValues)
{
    UINT scale = query_dc_dpi_scale(hdc);
    if (scale == 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (cValues == 0) return TRUE;
    if (!pValues) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cValues, sizeof(LONG), &bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pValues, bytes, &pst) ||
        !tt_probe_write_range(pValues, bytes, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }
    if (scale == 1u) return TRUE;

    for (UINT i = 0; i < cValues; i++) {
        LONG v = 0;
        memcpy(&v, pValues + i, sizeof v);
        int64_t p = (int64_t)v * (int64_t)scale;
        LONG out = (p > INT32_MAX) ? (LONG)INT32_MAX : (p < INT32_MIN) ? (LONG)INT32_MIN : (LONG)p;
        memcpy(pValues + i, &out, sizeof out);
    }
    return TRUE;
}

static WINAPI BOOL tt_PolyPatBlt(HDC hdc, DWORD rop, const POLYPATBLT_GDI_ *pPoly, DWORD count, DWORD mode)
{
    if (mode != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        gdi_shared_guard_ms g;
        if (!(g ? gdi_get_shared(hdc, G_DC) : gdi_get_locked_raw(hdc, G_DC))) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    if (count == 0) return TRUE;
    if (!pPoly) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t total_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(POLYPATBLT_GDI_), &total_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_read_range(pPoly, total_bytes, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return FALSE;
    }

    typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
    typedef BOOL (WINAPI *pb_t)(HDC, int, int, int, int, DWORD);
    static void *s_so, *s_pb;
    auto pSelect = cached_fn<so_t>(&s_so, "gdi32", "SelectObject");
    auto pPatBlt = cached_fn<pb_t>(&s_pb, "gdi32", "PatBlt");
    if (!pSelect || !pPatBlt) return FALSE;

    BOOL all_ok = TRUE;
    constexpr DWORD CHUNK = 64u;
    POLYPATBLT_GDI_ batch[CHUNK];
    for (DWORD base = 0; base < count; ) {
        DWORD n = std::min<DWORD>(CHUNK, count - base);
        if (!tt_peek_copy(batch, pPoly + base, (size_t)n * sizeof(POLYPATBLT_GDI_))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        for (DWORD i = 0; i < n; i++) {
            const POLYPATBLT_GDI_ &e = batch[i];
            HGDIOBJ prev_brush = nullptr;
            bool swapped = false;
            if (e.hBrush) {
                bool is_brush = false;
                {
                    gdi_guard g;
                    is_brush = (gdi_get(e.hBrush, G_BRUSH) != nullptr);
                }
                if (!is_brush) {
                    tt_set_last_error(ERROR_INVALID_HANDLE);
                    all_ok = FALSE;
                    continue;
                }
                prev_brush = pSelect(hdc, e.hBrush);
                if (!prev_brush) {
                    all_ok = FALSE;
                    continue;
                }
                swapped = true;
            }
            if (!pPatBlt(hdc, e.nXLeft, e.nYLeft, e.nWidth, e.nHeight, rop)) {
                all_ok = FALSE;
            }
            if (swapped) pSelect(hdc, prev_brush);
        }
        base += n;
    }
    return all_ok;
}

static WINAPI DWORD tt_SetLayoutWidth(HDC hdc, LONG wox, DWORD dwLayout)
{
    DWORD old_layout = 0xFFFFFFFFu;
    const gdi_obj *dc_obj = nullptr;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return 0xFFFFFFFFu; /* GDI_ERROR */
        }
        old_layout = dc->s.layout;
        dc->s.layout = dwLayout;
        dc_fast_publish(dc);
        dc_obj = dc;
    }
    prune_stale_gdi_map(g_dc_layout_width, g_dc_layout_width_prune_at, G_DC);
    bool oom = false;
    {
        tt::SysvScopedLock l(g_opm_icm_lock);
        if (!g_dc_layout_width.count(hdc) && !tt::try_hash_insert_probe(g_dc_layout_width)) {
            oom = true;
        } else {
            g_dc_layout_width[hdc] = { dc_obj, wox };
            __atomic_store_n(&g_opm_has_dc, 1u, __ATOMIC_RELEASE);
        }
    }
    if (oom) {
        gdi_guard g;
        if (gdi_dc *dc = gdi_get_dc(hdc); dc == dc_obj) {
            dc->s.layout = old_layout;
            dc_fast_publish(dc);
        }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0xFFFFFFFFu; /* GDI_ERROR */
    }
    return old_layout;
}

/* ============================================================================
 * 6. Display / Fullscreen / Screen DC Internals (5 exports)
 * ============================================================================ */

static WINAPI NTSTATUS tt_GdiFullscreenControl(DWORD FullscreenCommand,
                                               void *FullscreenInput, DWORD FullscreenInputLength,
                                               void *FullscreenOutput, ULONG *FullscreenOutputLength)
{
    NTSTATUS pst = ST_SUCCESS_;
    if (FullscreenInputLength > 0) {
        if (!FullscreenInput) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(FullscreenInput, FullscreenInputLength, &pst)) return pst;
    }
    if (FullscreenOutputLength) {
        ULONG out_len = 0;
        if (!tt_probe_read_val(FullscreenOutputLength, &out_len, &pst)) return pst;
        if (!tt_probe_write_range(FullscreenOutputLength, sizeof(ULONG), &pst)) return pst;
        if (out_len > 0) {
            if (!FullscreenOutput) return ST_INVALID_PARAMETER_;
            if (!tt_probe_write_range(FullscreenOutput, out_len, &pst)) return pst;
        }
    }
    if (FullscreenCommand > 14u) return ST_INVALID_PARAMETER_;
    /* Console VGA fullscreen transitions are not supported on Wayland / Windows 10+. */
    return ST_NOT_SUPPORTED_;
}

static WINAPI DWORD tt_GdiGetBitmapBitsSize(const BIH *lpbmi)
{
    if (!lpbmi) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    NTSTATUS pst = ST_SUCCESS_;
    DWORD bsz = 0;
    if (!tt_probe_read_val((const DWORD *)lpbmi, &bsz, &pst)) {
        tt_set_last_error(nt_probe_to_win32(pst));
        return 0;
    }
    int64_t w = 0, h = 0;
    uint32_t planes = 0, bpp = 0, comp = 0, szimg = 0;
    if (bsz == 12u) {
        if (!tt_probe_read_range(lpbmi, 12u, &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return 0;
        }
        WORD c[4];
        memcpy(c, (const uint8_t *)lpbmi + 4, sizeof c);
        w = c[0];
        h = c[1];
        planes = c[2];
        bpp = c[3];
        comp = 0;
        szimg = 0;
    } else if (bsz >= 40u) {
        if (!tt_probe_read_range(lpbmi, sizeof(BIH), &pst)) {
            tt_set_last_error(nt_probe_to_win32(pst));
            return 0;
        }
        BIH hdr;
        memcpy(&hdr, lpbmi, sizeof hdr);
        w = hdr.biWidth;
        h = hdr.biHeight;
        planes = hdr.biPlanes;
        bpp = hdr.biBitCount;
        comp = hdr.biCompression;
        szimg = hdr.biSizeImage;
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    if (comp == 1u /* BI_RLE8 */ || comp == 2u /* BI_RLE4 */ ||
        comp == 4u /* BI_JPEG */ || comp == 5u /* BI_PNG */) {
        return szimg;
    }
    if (w <= 0 || h == 0 || planes != 1u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (bpp != 1u && bpp != 4u && bpp != 8u && bpp != 16u && bpp != 24u && bpp != 32u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (comp != 0u && comp != 3u && comp != 6u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint64_t abs_h = h < 0 ? (uint64_t)-(int64_t)h : (uint64_t)h;
    uint64_t row_bits = (uint64_t)w * (uint64_t)bpp;
    if (row_bits > 0xFFFFFFFFULL) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint64_t stride = ((row_bits + 31ULL) >> 5) << 2;
    if (stride == 0 || abs_h > (uint64_t)INT32_MAX / stride) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return (DWORD)(stride * abs_h);
}

static WINAPI HDC tt_GdiGetDC(HANDLE SpoolFileHandle)
{
    if (!SpoolFileHandle) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    /* Validate SpoolFileHandle via gdi32!GdiGetDevmodeForPage (pass NULL out-ptrs). */
    typedef BOOL (WINAPI *gdm_t)(HANDLE, DWORD, void **, void **);
    static void *s_gdm;
    auto pGdm = cached_fn<gdm_t>(&s_gdm, "gdi32", "GdiGetDevmodeForPage");
    if (!pGdm || !pGdm(SpoolFileHandle, 1u, nullptr, nullptr)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    HDC cached = nullptr;
    {
        tt::SysvScopedLock l(g_opm_icm_lock);
        auto it = g_spool_dc_map.find(SpoolFileHandle);
        if (it != g_spool_dc_map.end()) cached = it->second;
    }
    if (cached) {
        bool alive = false;
        {
            gdi_guard g;
            alive = (gdi_get_dc(cached) != nullptr);
        }
        if (alive) return cached;
        tt::SysvScopedLock l(g_opm_icm_lock);
        auto it = g_spool_dc_map.find(SpoolFileHandle);
        if (it != g_spool_dc_map.end() && it->second == cached) {
            g_spool_dc_map.erase(it);
            g_gdi_dc_owned.erase(cached);
        }
    }
    typedef HDC (WINAPI *ccd_t)(HDC);
    static void *s_ccd;
    auto pCcd = cached_fn<ccd_t>(&s_ccd, "gdi32", "CreateCompatibleDC");
    if (!pCcd) return nullptr;
    HDC hdc = pCcd(nullptr);
    if (!hdc) return nullptr;
    HDC existing = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_opm_icm_lock);
        auto it = g_spool_dc_map.find(SpoolFileHandle);
        if (it != g_spool_dc_map.end()) {
            existing = it->second;
        } else {
            size_t b1 = 0, b2 = 0, total = 0;
            bool need_own = !g_gdi_dc_owned.count(hdc);
            bool ok = tt::hash_insert_probe_bytes(g_spool_dc_map, &b1) &&
                      (!need_own || tt::hash_insert_probe_bytes(g_gdi_dc_owned, &b2)) &&
                      !__builtin_add_overflow(b1, b2, &total) &&
                      tt::try_alloc_probe(total);
            if (!ok) {
                oom = true;
            } else {
                g_spool_dc_map[SpoolFileHandle] = hdc;
                if (need_own) g_gdi_dc_owned.insert(hdc);
                __atomic_store_n(&g_opm_has_dc, 1u, __ATOMIC_RELEASE);
                return hdc;
            }
        }
    }
    if (oom) {
        typedef BOOL (WINAPI *ddc_t)(HDC);
        static void *s_ddc;
        if (auto pDdc = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC")) pDdc(hdc);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    /* Check if the raced cached DC is alive; if dead, replace it with ours. */
    bool existing_alive = false;
    {
        gdi_guard g;
        existing_alive = (gdi_get_dc(existing) != nullptr);
    }
    if (!existing_alive) {
        tt::SysvScopedLock l(g_opm_icm_lock);
        auto it = g_spool_dc_map.find(SpoolFileHandle);
        if (it == g_spool_dc_map.end() || it->second == existing) {
            bool need_map = (it == g_spool_dc_map.end());
            bool need_own = !g_gdi_dc_owned.count(hdc);
            size_t b1 = 0, b2 = 0, total = 0;
            bool ok = (!need_map || tt::hash_insert_probe_bytes(g_spool_dc_map, &b1)) &&
                      (!need_own || tt::hash_insert_probe_bytes(g_gdi_dc_owned, &b2)) &&
                      (!(b1 || b2) || (!__builtin_add_overflow(b1, b2, &total) && tt::try_alloc_probe(total)));
            if (!ok) {
                oom = true;
            } else {
                g_gdi_dc_owned.erase(existing);
                g_spool_dc_map[SpoolFileHandle] = hdc;
                if (need_own) g_gdi_dc_owned.insert(hdc);
                __atomic_store_n(&g_opm_has_dc, 1u, __ATOMIC_RELEASE);
                return hdc;
            }
        } else {
            existing = it->second;
        }
    }
    if (oom) {
        typedef BOOL (WINAPI *ddc_t)(HDC);
        static void *s_ddc;
        if (auto pDdc = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC")) pDdc(hdc);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    typedef BOOL (WINAPI *ddc_t)(HDC);
    static void *s_ddc;
    auto pDdc = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC");
    if (pDdc) pDdc(hdc);
    return existing;
}

static WINAPI TT_NOSP BOOL tt_GdiIsScreenDC(HDC hdc)
{
    if (!hdc) return FALSE;
    gdi_shared_guard_ms g;
    uint32_t v = (uint32_t)(uintptr_t)hdc, i = v & 0xFFFFu;
    if (!i) return FALSE;
    const gdi_slot &sl = gdi_slots[i];
    uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
    if ((meta >> 16) != (v >> 16)) return FALSE;
    int ty = (int)(meta & 0xFFu);
    if (!gdi_type_matches(G_DC, ty)) return FALSE;
    gdi_obj *o = __atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE);
    if (!o) return FALSE;
    if (g.stripe >= 0 && ty == G_MEMDC) {
        gdi_obj_fast_lock(o);
        bool ok = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE) == meta &&
                  __atomic_load_n(&sl.obj, __ATOMIC_RELAXED) == o;
        int kind = ok ? static_cast<gdi_dc *>(o)->kind : 0;
        gdi_obj_fast_unlock(o);
        return (kind == 1 /* window */ || kind == 2 /* screen */) ? TRUE : FALSE;
    }
    int kind = static_cast<gdi_dc *>(o)->kind;
    return (kind == 1 /* window */ || kind == 2 /* screen */) ? TRUE : FALSE;
}

static WINAPI BOOL tt_GdiReleaseDC(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool owned = false;
    {
        tt::ScopedLock l(g_opm_icm_lock);
        auto it = g_gdi_dc_owned.find(hdc);
        if (it != g_gdi_dc_owned.end()) {
            g_gdi_dc_owned.erase(it);
            for (auto sit = g_spool_dc_map.begin(); sit != g_spool_dc_map.end(); ) {
                if (sit->second == hdc) sit = g_spool_dc_map.erase(sit);
                else ++sit;
            }
            owned = true;
        }
    }
    if (owned) {
        typedef BOOL (WINAPI *ddc_t)(HDC);
        static void *s_ddc;
        auto pDdc = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC");
        return (pDdc && pDdc(hdc)) ? TRUE : FALSE;
    }
    HWND hwnd = nullptr;
    int kind = -1;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        kind = dc->kind;
        hwnd = dc->hwnd;
    }
    if (kind == 1 || kind == 2) {
        typedef int (WINAPI *rdc_t)(HWND, HDC);
        static void *s_rdc;
        auto pRdc = cached_fn<rdc_t>(&s_rdc, "user32", "ReleaseDC");
        return (pRdc && pRdc(hwnd, hdc) != 0) ? TRUE : FALSE;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

/* ---- DDC/CI physical monitor control (6 NtGdiDDCCI* exports, returning NTSTATUS) ---- */
namespace {
constexpr const char DDCCI_CAP_STR[] = "(prot(monitor)type(LCD)cmds(01 02 03 07 0C F3)vcp(10 12 14(05 08 0B) 16 18 1A 60(0F 11) B6 C6 C8 C9 DF))";
#pragma pack(push, 1)
struct DDCCI_TIMING_REPORT_ {
    DWORD dwHorizontalFrequencyInHZ;
    DWORD dwVerticalFrequencyInHZ;
    BYTE  bTimingStatusByte;
};
#pragma pack(pop)
static_assert(sizeof(DDCCI_TIMING_REPORT_) == 9, "MC_TIMING_REPORT must be 9 bytes");

static phys_mon_data *resolve_phys_mon(HANDLE h, tt::Ref &ref)
{
    if (!h) return nullptr;
    ref = tt::handle(h, TT_OBJ_CUSTOM);
    if (!ref || ref->u.custom.kind != TT_PHYS_MON_KIND_ || !ref->u.custom.data) return nullptr;
    return static_cast<phys_mon_data *>(ref->u.custom.data);
}
} // namespace

static WINAPI NTSTATUS tt_DDCCIGetCapabilitiesStringLength(HANDLE hMonitor, DWORD *pdwLength)
{
    if (!pdwLength) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pdwLength, sizeof(DWORD), &pst)) return pst;
    tt::Ref ref;
    if (!resolve_phys_mon(hMonitor, ref)) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    DWORD len = (DWORD)sizeof(DDCCI_CAP_STR);
    memcpy(pdwLength, &len, sizeof len);
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_DDCCIGetCapabilitiesString(HANDLE hMonitor, char *pszString, DWORD dwLength)
{
    if (dwLength == 0) return ST_BUFFER_TOO_SMALL_;
    if (!pszString) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pszString, dwLength, &pst)) return pst;
    tt::Ref ref;
    if (!resolve_phys_mon(hMonitor, ref)) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    if (dwLength < sizeof(DDCCI_CAP_STR)) return ST_BUFFER_TOO_SMALL_;
    memcpy(pszString, DDCCI_CAP_STR, sizeof(DDCCI_CAP_STR));
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_DDCCIGetTimingReport(HANDLE hMonitor, void *pmtrMonitorTimingReport)
{
    if (!pmtrMonitorTimingReport) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = ST_SUCCESS_;
    if (!tt_probe_write_range(pmtrMonitorTimingReport, sizeof(DDCCI_TIMING_REPORT_), &pst)) return pst;
    tt::Ref ref;
    if (!resolve_phys_mon(hMonitor, ref)) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    DDCCI_TIMING_REPORT_ rpt{};
    rpt.dwHorizontalFrequencyInHZ = 67500u;
    rpt.dwVerticalFrequencyInHZ   = 6000u;   /* 60.00 Hz in 0.01 Hz units */
    rpt.bTimingStatusByte         = 0x03u;   /* H+V sync positive */
    memcpy(pmtrMonitorTimingReport, &rpt, sizeof rpt);
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_DDCCIGetVCPFeature(HANDLE hMonitor, DWORD dwVCPCode, DWORD *pvct,
                                             DWORD *pdwCurrentValue, DWORD *pdwMaximumValue)
{
    NTSTATUS pst = ST_SUCCESS_;
    if (pvct && !tt_probe_write_range(pvct, sizeof(DWORD), &pst)) return pst;
    if (pdwCurrentValue && !tt_probe_write_range(pdwCurrentValue, sizeof(DWORD), &pst)) return pst;
    if (pdwMaximumValue && !tt_probe_write_range(pdwMaximumValue, sizeof(DWORD), &pst)) return pst;
    tt::Ref ref;
    phys_mon_data *pm = resolve_phys_mon(hMonitor, ref);
    if (!pm) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    DWORD cur = 50u, maxv = 100u;
    if (dwVCPCode == 0xDFu /* VCP version */) { cur = 0x0202u; maxv = 0xFFFFu; }
    else {
        tt::ScopedLock l(g_opm_icm_lock);
        auto it = pm->vcp_values.find(dwVCPCode);
        if (it != pm->vcp_values.end()) cur = it->second;
    }
    DWORD vct = 1u /* MC_SET_PARAMETER */;
    if (pvct) memcpy(pvct, &vct, sizeof vct);
    if (pdwCurrentValue) memcpy(pdwCurrentValue, &cur, sizeof cur);
    if (pdwMaximumValue) memcpy(pdwMaximumValue, &maxv, sizeof maxv);
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_DDCCISetVCPFeature(HANDLE hMonitor, DWORD dwVCPCode, DWORD dwNewValue)
{
    tt::Ref ref;
    phys_mon_data *pm = resolve_phys_mon(hMonitor, ref);
    if (!pm) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    tt::SysvScopedLock l(g_opm_icm_lock);
    if (!pm->vcp_values.count(dwVCPCode) && !tt::try_hash_insert_probe(pm->vcp_values))
        return ST_NO_MEMORY_;
    pm->vcp_values[dwVCPCode] = dwNewValue;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_DDCCISaveCurrentSettings(HANDLE hMonitor)
{
    tt::Ref ref;
    if (!resolve_phys_mon(hMonitor, ref)) return ST_GRAPHICS_INVALID_PHYSICAL_MONITOR_HANDLE_;
    return ST_SUCCESS_;
}

TT_EXPORTS("gdi32", gdi32_opm_icm_dpi,
    /* ICM / Color Management (6) */
    TT_X(CheckColorsInGamut),
    TT_X(ColorCorrectPalette),
    TT_X(ColorMatchToTarget),
    TT_X(FreeImageColorMatcher),
    TT_X(LoadImageColorMatcherA),
    TT_X(LoadImageColorMatcherW),
    /* OPM / COPP / HDCP Certificates (13) */
    TT_X(ConfigureOPMProtectedOutput),
    TT_X(CreateOPMProtectedOutput),
    TT_X(CreateOPMProtectedOutputs),
    TT_X(DestroyOPMProtectedOutput),
    TT_X(GetCOPPCompatibleOPMInformation),
    TT_X(GetCertificate),
    TT_X(GetCertificateByHandle),
    TT_X(GetCertificateSize),
    TT_X(GetCertificateSizeByHandle),
    TT_X(GetOPMInformation),
    TT_X(GetOPMRandomNumber),
    TT_X(GetSuggestedOPMProtectedOutputArraySize),
    TT_X(SetOPMSigningKeyAndSequenceNumbers),
    /* Physical Monitors (5) */
    TT_X(DestroyPhysicalMonitorInternal),
    TT_X(GetNumberOfPhysicalMonitors),
    TT_X(GetPhysicalMonitorDescription),
    TT_X(GetPhysicalMonitorFromTargetInternal),
    TT_X(GetPhysicalMonitors),
    /* DX / DWM Surface Rendering & Session DIBs (6) */
    TT_X(BeginGdiRendering),
    TT_X(CreateBitmapFromDxSurface),
    TT_X(CreateBitmapFromDxSurface2),
    TT_X(CreateSessionMappedDIBSection),
    TT_X(DwmCreatedBitmapRemotingOutput),
    TT_X(EndGdiRendering),
    /* DPI Scaling, Bitmap/Brush Attributes, PolyPatBlt, SetLayoutWidth (15) */
    TT_X(ClearBitmapAttributes),
    TT_X(ClearBrushAttributes),
    TT_X(CreateDPIScaledDIBSection),
    TT_X(CreateScaledCompatibleBitmap),
    TT_X(GetBitmapAttributes),
    TT_X(GetBitmapDpiScaleValue),
    TT_X(GetBrushAttributes),
    TT_X(GetCurrentDpiInfo),
    TT_X(GetDCDpiScaleValue),
    TT_X(PolyPatBlt),
    TT_X(ScaleRgn),
    TT_X(ScaleValues),
    TT_X(SetBitmapAttributes),
    TT_X(SetBrushAttributes),
    TT_X(SetLayoutWidth),
    /* Display / Fullscreen / Screen DC Internals (5) */
    TT_X(GdiFullscreenControl),
    TT_X(GdiGetBitmapBitsSize),
    TT_X(GdiGetDC),
    TT_X(GdiIsScreenDC),
    TT_X(GdiReleaseDC),
    /* DDC/CI Monitor Control (6) */
    TT_X(DDCCIGetCapabilitiesString),
    TT_X(DDCCIGetCapabilitiesStringLength),
    TT_X(DDCCIGetTimingReport),
    TT_X(DDCCIGetVCPFeature),
    TT_X(DDCCISaveCurrentSettings),
    TT_X(DDCCISetVCPFeature))
