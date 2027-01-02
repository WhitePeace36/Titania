/*
 * gdi_font_emf_ext.cpp: gdi32.dll Wave GDI-2 (Topic 558) — 54 exports covering:
 *   - Fonts, EUDC, Glyphs, Font Tracking & Enumeration (29):
 *     AddFontResourceTracking, AnyLinkedFonts, EudcLoadLinkW, EudcUnloadLinkW,
 *     GdiAddFontResourceW, GdiAddInitialFonts, GdiConsoleTextOut,
 *     GdiGetVariationStoreDelta, GdiLoadType1Fonts, GdiQueryFonts,
 *     GdiSupportsFontChangeEvent, GetCharABCWidthsFloatI, GetCharWidthWOW,
 *     GetETM, GetEUDCTimeStamp, GetEUDCTimeStampExW, GetFontAssocStatus,
 *     GetFontResourceInfo, GetGlyphOutlineWow, GetHFONT,
 *     GetProcessSessionFonts, GetStringBitmapA, GetStringBitmapW,
 *     GetTextExtentExPointWPri, GetTextFaceAliasW, QueryFontAssocStatus,
 *     RemoveFontResourceTracking, SetFontEnumeration, UnloadNetworkFonts
 *   - EMF Spooling, Forms, Printer, Script, GLS & DeviceCapabilitiesEx (25):
 *     DeviceCapabilitiesEx, DeviceCapabilitiesExA, DeviceCapabilitiesExW,
 *     EndFormPage, GdiAddGlsBounds, GdiAddGlsRecord,
 *     GdiArtificialDecrementDriver, GdiEndDocEMF, GdiEndPageEMF,
 *     GdiGetPageCount, GdiGetPageHandle, GdiPlayDCScript, GdiPlayEMF,
 *     GdiPlayJournal, GdiPlayPageEMF, GdiPlayPrivatePageEMF, GdiPlayScript,
 *     GdiPrinterThunk, GdiResetDCEMF, GdiStartDocEMF, GdiStartPageEMF,
 *     IsValidEnhMetaRecord, IsValidEnhMetaRecordOffExt, StartFormPage,
 *     gdiPlaySpoolStream
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/endian.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include "gdi_internal.h"
#include "print.h"
#include "user.h"

#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <wctype.h>
#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

/* ---- Status / error constants ---- */
constexpr NTSTATUS ST_SUCCESS_            = 0x00000000;
constexpr NTSTATUS ST_GUARD_PAGE_         = (NTSTATUS)0x80000001u;
constexpr NTSTATUS ST_ACCESS_VIOLATION_   = (NTSTATUS)0xC0000005u;
constexpr DWORD ERR_NOACCESS_             = 998u;
constexpr DWORD ERR_NO_MORE_ITEMS_        = 259u;
constexpr DWORD ERR_NOT_SUPPORTED_        = 50u;
constexpr DWORD ERR_INVALID_STATE_        = 5023u;
constexpr DWORD GDI_ERR_                  = 0xFFFFFFFFu;
constexpr int   SP_ERROR_                 = -1;

constexpr DWORD STAMP_DESIGNVECTOR_       = 0x08007664u;
constexpr DWORD EMF_SIGNATURE_            = 0x464D4520u; /* " EMF" */
constexpr DWORD EMF_PP_NORMAL_            = 1u;

/* ---- ABI structs ---- */
struct POLYTEXTW_GDI_ {
    int     x;
    int     y;
    UINT    n;
    LPCWSTR lpstr;
    UINT    uiFlags;
    RECT    rcl;
    int    *pdx;
};
static_assert(sizeof(POLYTEXTW_GDI_) == (TT_64 ? 56 : 40), "POLYTEXTW ABI size");

struct ABC_GDI_ {
    int  abcA;
    UINT abcB;
    int  abcC;
};
static_assert(sizeof(ABC_GDI_) == 12, "ABC size");

struct ABCFLOAT_GDI_ {
    float abcfA;
    float abcfB;
    float abcfC;
};
static_assert(sizeof(ABCFLOAT_GDI_) == 12, "ABCFLOAT size");

struct GLYPHMETRICS_GDI_ {
    UINT  gmBlackBoxX;
    UINT  gmBlackBoxY;
    POINT gmptGlyphOrigin;
    short gmCellIncX;
    short gmCellIncY;
};
static_assert(sizeof(GLYPHMETRICS_GDI_) == 20, "GLYPHMETRICS size");

struct FIXED_GDI_ {
    WORD  fract;
    short value;
};

struct MAT2_GDI_ {
    FIXED_GDI_ eM11, eM12, eM21, eM22;
};
static_assert(sizeof(MAT2_GDI_) == 16, "MAT2 size");

struct EXTTEXTMETRIC_GDI_ {
    short emSize;
    short emPointSize;
    short emOrientation;
    short emMasterHeight;
    short emMinScale;
    short emMaxScale;
    short emMasterUnits;
    short emCapHeight;
    short emXHeight;
    short emLowerCaseAscent;
    short emLowerCaseDescent;
    short emSlant;
    short emSuperScript;
    short emSubScript;
    short emSuperScriptSize;
    short emSubScriptSize;
    short emUnderlineOffset;
    short emUnderlineWidth;
    short emDoubleUpperUnderlineOffset;
    short emDoubleLowerUnderlineOffset;
    short emDoubleUpperUnderlineWidth;
    short emDoubleLowerUnderlineWidth;
    short emStrikeOutOffset;
    short emStrikeOutWidth;
    WORD  emKernPairs;
    WORD  emKernTracks;
};
static_assert(sizeof(EXTTEXTMETRIC_GDI_) == 52, "EXTTEXTMETRIC size");

struct TEXTMETRICW_GDI_ {
    LONG  tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading;
    LONG  tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang;
    LONG  tmDigitizedAspectX, tmDigitizedAspectY;
    WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
    BYTE  tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet;
};
static_assert(sizeof(TEXTMETRICW_GDI_) == 60, "TEXTMETRICW size");

struct PANOSE_GDI_ {
    BYTE b[10];
};

struct OUTLINETEXTMETRICW_GDI_ {
    UINT otmSize;
    TEXTMETRICW_GDI_ otmTextMetrics;
    BYTE otmFiller;
    PANOSE_GDI_ otmPanoseNumber;
    UINT otmfsSelection, otmfsType;
    int otmsCharSlopeRise, otmsCharSlopeRun, otmItalicAngle;
    UINT otmEMSquare;
    int otmAscent, otmDescent;
    UINT otmLineGap, otmsCapEmHeight, otmsXHeight;
    RECT otmrcFontBox;
    int otmMacAscent, otmMacDescent;
    UINT otmMacLineGap, otmusMinimumPPEM;
    POINT otmptSubscriptSize, otmptSubscriptOffset;
    POINT otmptSuperscriptSize, otmptSuperscriptOffset;
    UINT otmsStrikeoutSize;
    int otmsStrikeoutPosition;
    int otmsUnderscoreSize, otmsUnderscorePosition;
    char *otmpFamilyName, *otmpFaceName, *otmpStyleName, *otmpFullName;
};

struct LOGFONTA_GDI_ {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    char lfFaceName[32];
};
static_assert(sizeof(LOGFONTA_GDI_) == 60, "LOGFONTA size");

struct UNIVERSAL_FONT_ID_ {
    ULONG CheckSum;
    ULONG Index;
};
static_assert(sizeof(UNIVERSAL_FONT_ID_) == 8, "UNIVERSAL_FONT_ID size");

struct DESIGNVECTOR_HDR_ {
    DWORD dvReserved;
    DWORD dvNumAxes;
};
static_assert(sizeof(DESIGNVECTOR_HDR_) == 8, "DESIGNVECTOR_HDR size");

struct DOCINFOW_GDI_ {
    int     cbSize;
    LPCWSTR lpszDocName;
    LPCWSTR lpszOutput;
    LPCWSTR lpszDatatype;
    DWORD   fwType;
};

struct EMR_HDR_ {
    DWORD iType;
    DWORD nSize;
};
static_assert(sizeof(EMR_HDR_) == 8, "EMR_HDR size");

struct ENHMETAHEADER_MIN_ {
    DWORD iType;
    DWORD nSize;
    RECT  rclBounds;
    RECT  rclFrame;
    DWORD dSignature;
    DWORD nVersion;
    DWORD nBytes;
    DWORD nRecords;
    WORD  nHandles;
    WORD  sReserved;
    DWORD nDescription;
    DWORD offDescription;
    DWORD nPalEntries;
    SIZE  szlDevice;
    SIZE  szlMillimeters;
};
static_assert(sizeof(ENHMETAHEADER_MIN_) == 88, "ENHMETAHEADER min size");

struct STRINGBITMAP_HDR_ {
    UINT uiWidth;
    UINT uiHeight;
};
static_assert(sizeof(STRINGBITMAP_HDR_) == 8, "STRINGBITMAP_HDR size");

/* ---- Builtin lookup helper ---- */
template <class F>
F cached_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}

/* ---- Probe status -> Win32 LastError ---- */
DWORD probe_err(NTSTATUS st)
{
    return (st == ST_ACCESS_VIOLATION_ || st == ST_GUARD_PAGE_) ? ERR_NOACCESS_ : ERROR_INVALID_PARAMETER;
}

/* ---- Safe guest string snapshot helpers (unbounded, fallible) ---- */
template <class Ch> struct GuestStrBuf {
    std::unique_ptr<Ch[]> buf;
    size_t len = 0;
    const Ch *c_str() const { static const Ch z = 0; return buf ? buf.get() : &z; }
    bool empty() const { return len == 0; }
};

template <class Ch> bool read_guest_str_buf(const Ch *s, GuestStrBuf<Ch> &out, bool allow_null = false)
{
    out.buf.reset();
    out.len = 0;
    tt_probe_str_status st;
    size_t len = 0;
    std::string a;
    std::u16string w;
    if constexpr (sizeof(Ch) == 1) {
        st = tt_peek_cstr_u8(reinterpret_cast<const char *>(s), a, SIZE_MAX, false);
        len = a.size();
    } else {
        st = tt_peek_cstr_u16(reinterpret_cast<const WCHAR *>(s), w, SIZE_MAX, false);
        len = w.size();
    }
    if (st == TT_PROBE_STR_NULL) {
        if (allow_null) return true;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    if (st != TT_PROBE_STR_OK) {
        tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERR_NOACCESS_);
        return false;
    }
    size_t bytes = 0, need = 0;
    if (!tt::checked_mul(len, sizeof(Ch), &bytes) || !tt::checked_add(len, (size_t)1u, &need)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    std::unique_ptr<Ch[]> tmp(new (std::nothrow) Ch[need]);
    if (!tmp) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (bytes) {
        if constexpr (sizeof(Ch) == 1) memcpy(tmp.get(), a.data(), bytes);
        else memcpy(tmp.get(), w.data(), bytes);
    }
    tmp[len] = 0;
    out.buf = std::move(tmp);
    out.len = len;
    return true;
}

bool read_guest_cstr(LPCSTR s, std::string &out, bool allow_null = false)
{
    tt_probe_str_status st = tt_peek_cstr_u8(s, out, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OK) return true;
    if (st == TT_PROBE_STR_NULL) {
        if (allow_null) return true;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERR_NOACCESS_);
    return false;
}

bool read_guest_wstr(LPCWSTR s, std::u16string &out, bool allow_null = false)
{
    tt_probe_str_status st = tt_peek_cstr_u16(s, out, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OK) return true;
    if (st == TT_PROBE_STR_NULL) {
        if (allow_null) return true;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERR_NOACCESS_);
    return false;
}

bool acp_to_u16_buf(const char *a, size_t len, GuestStrBuf<WCHAR> &out)
{
    out.buf.reset();
    out.len = 0;
    if (!a || !len) return true;
    if (len > (size_t)INT_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    int need = tt_acp_to_utf16(a, (int)len, nullptr, 0);
    if (need <= 0) return true;
    size_t alloc_n = 0;
    if (!tt::checked_add((size_t)need, (size_t)1u, &alloc_n)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    std::unique_ptr<WCHAR[]> tmp(new (std::nothrow) WCHAR[alloc_n]);
    if (!tmp) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    int got = tt_acp_to_utf16(a, (int)len, tmp.get(), need);
    if (got < 0) return false;
    tmp[(size_t)got] = 0;
    out.buf = std::move(tmp);
    out.len = (size_t)got;
    return true;
}

std::u16string acp_to_u16(const std::string &a)
{
    if (a.empty()) return {};
    GuestStrBuf<WCHAR> tmp;
    if (!acp_to_u16_buf(a.data(), a.size(), tmp) || !tmp.len) return {};
    std::u16string w;
    if (tmp.len > w.max_size()) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return {};
    }
    w.assign((const char16_t *)tmp.buf.get(), tmp.len);
    return w;
}

std::string u16_to_acp(const std::u16string &w)
{
    if (w.empty()) return {};
    if (w.size() > (size_t)INT_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return {};
    }
    int need = tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), nullptr, 0);
    if (need <= 0) return {};
    std::unique_ptr<char[]> tmp(new (std::nothrow) char[(size_t)need]);
    if (!tmp) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return {};
    }
    int got = tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), tmp.get(), need);
    if (got <= 0) return {};
    std::string a;
    if ((size_t)got > a.max_size()) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return {};
    }
    a.assign(tmp.get(), (size_t)got);
    return a;
}

std::u16string lower_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) c = (char16_t)tt_downcase16_hot((wint_t)c);
    return r;
}

bool is_unc_path_u16(const std::u16string &s)
{
    return s.size() >= 3 && (s[0] == u'\\' || s[0] == u'/') && (s[1] == u'\\' || s[1] == u'/');
}

uint32_t fnv1a_u16(const std::u16string &s)
{
    uint32_t h = tt_fnv1a_32(s.data(), s.size() * sizeof(char16_t));
    return h ? h : 1u;
}

/* ---- Snapshot live DC identity without holding gdi_lock() afterward ---- */
const gdi_obj *dc_identity(HDC hdc, int *kind_out = nullptr, int *type_out = nullptr)
{
    if (!hdc) return nullptr;
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hdc);
    if (!dc) return nullptr;
    if (kind_out) *kind_out = dc->kind;
    if (type_out) *type_out = dc->type;
    return static_cast<const gdi_obj *>(dc);
}

/* ---- Side-table state (NEVER nested with gdi_lock()) ---- */
struct font_track_entry {
    std::u16string orig_path;
    uint32_t ref_count = 0;
    int added_faces = 0;
    int flags = 0;
};

struct eudc_link_entry {
    std::u16string base_lower; /* empty = system-wide link */
    std::u16string path_lower;
    std::u16string orig_path;
    int priority = 0;
    int link_type = 0;
    bool loaded_in_gdi = false;
};

struct form_page_state {
    const gdi_obj *obj = nullptr;
    bool in_form_page = false;
    bool started_printer_page = false;
    uint32_t page_count = 0;
};

struct gls_record_item {
    tt::TryBuf data;
    bool has_rect = false;
    RECT rc = {};
};

struct gls_dc_state {
    const gdi_obj *obj = nullptr;
    bool has_bounds = false;
    RECT bounds = {};
    std::vector<gls_record_item> records;
};

struct emf_spool_doc {
    uint64_t gen = 0;
    bool doc_started = false;
    bool in_page = false;
    DWORD last_optimization = 0;
    std::u16string doc_name;
    std::u16string output_path;
    std::u16string datatype;
    std::vector<uint8_t> devmode_bytes;
    std::vector<HGDIOBJ> pages; /* owned HENHMETAFILE handles */
    HDC active_rec_dc = nullptr; /* active EMF recorder while in_page */
};

pthread_mutex_t g_font_emf_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::u16string, font_track_entry> g_font_tracking;
std::vector<eudc_link_entry> g_eudc_links;
std::unordered_map<std::u16string, ULONG> g_eudc_face_ts;
std::unordered_map<HDC, form_page_state> g_form_pages;
std::unordered_map<HDC, gls_dc_state> g_gls_state;
size_t g_form_prune_at = 64;
size_t g_gls_prune_at = 64;
uint32_t g_font_emf_has_dc = 0;

extern "C" void tt_gdi_font_emf_dc_erase(HDC hdc)
{
    if (!hdc || !__atomic_load_n(&g_font_emf_has_dc, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(g_font_emf_lock);
    g_form_pages.erase(hdc);
    g_gls_state.erase(hdc);
    if (g_form_pages.size() < g_form_prune_at / 4)
        g_form_prune_at = std::max<size_t>(64, g_form_pages.size() * 2);
    if (g_gls_state.size() < g_gls_prune_at / 4)
        g_gls_prune_at = std::max<size_t>(64, g_gls_state.size() * 2);
    if (g_form_pages.empty() && g_gls_state.empty())
        __atomic_store_n(&g_font_emf_has_dc, 0u, __ATOMIC_RELEASE);
}
std::unordered_map<std::u16string, int32_t> g_driver_refs;
std::unordered_map<HANDLE, emf_spool_doc> g_emf_spools;
uint64_t g_emf_spool_gen = 1;

ULONG g_eudc_timestamp = 1u;
ULONG g_font_enum_type = 0u;
int32_t g_initial_fonts_ready = 0;
int32_t g_type1_fonts_ready = 0;
int64_t g_font_query_ts = 1;

/* ---- Stale side-table pruning (never nests g_font_emf_lock with gdi_lock()) ---- */
void prune_stale_dc_maps()
{
    std::vector<std::pair<HDC, const gdi_obj *>> form_snap;
    std::vector<std::pair<HDC, const gdi_obj *>> gls_snap;
    bool scanned_form = false, scanned_gls = false;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        if (g_form_pages.size() > g_form_prune_at && tt::try_vec_grow(form_snap, g_form_pages.size())) {
            scanned_form = true;
            for (const auto &kv : g_form_pages) form_snap.push_back({ kv.first, kv.second.obj });
        }
        if (g_gls_state.size() > g_gls_prune_at && tt::try_vec_grow(gls_snap, g_gls_state.size())) {
            scanned_gls = true;
            for (const auto &kv : g_gls_state) gls_snap.push_back({ kv.first, kv.second.obj });
        }
    }
    if (!scanned_form && !scanned_gls) return;

    std::vector<std::pair<HDC, const gdi_obj *>> dead_form, dead_gls;
    {
        gdi_guard g;
        for (const auto &p : form_snap) {
            if (static_cast<const gdi_obj *>(gdi_get_dc(p.first)) != p.second &&
                tt::try_vec_grow(dead_form, dead_form.size() + 1u))
                dead_form.push_back(p);
        }
        for (const auto &p : gls_snap) {
            if (static_cast<const gdi_obj *>(gdi_get_dc(p.first)) != p.second &&
                tt::try_vec_grow(dead_gls, dead_gls.size() + 1u))
                dead_gls.push_back(p);
        }
    }
    tt::SysvScopedLock l(g_font_emf_lock);
    for (const auto &p : dead_form) {
        auto it = g_form_pages.find(p.first);
        if (it != g_form_pages.end() && it->second.obj == p.second)
            g_form_pages.erase(it);
    }
    for (const auto &p : dead_gls) {
        auto it = g_gls_state.find(p.first);
        if (it != g_gls_state.end() && it->second.obj == p.second)
            g_gls_state.erase(it);
    }
    if (scanned_form) {
        size_t sz = g_form_pages.size();
        g_form_prune_at = std::max<size_t>(64, sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
    }
    if (scanned_gls) {
        size_t sz = g_gls_state.size();
        g_gls_prune_at = std::max<size_t>(64, sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
    }
    if (g_form_pages.empty() && g_gls_state.empty())
        __atomic_store_n(&g_font_emf_has_dc, 0u, __ATOMIC_RELEASE);
}

bool is_valid_spool_handle(HANDLE h)
{
    if (!h) return false;
    typedef BOOL (WINAPI *gdm_t)(HANDLE, DWORD, void **, void **);
    static void *s_gdm;
    auto pGdm = cached_fn<gdm_t>(&s_gdm, "gdi32", "GdiGetDevmodeForPage");
    return pGdm && pGdm(h, 1u, nullptr, nullptr);
}

void destroy_emf_handles(std::vector<HGDIOBJ> &pages, std::vector<HDC> &rec_dcs)
{
    typedef HGDIOBJ (WINAPI *cemf_t)(HDC);
    typedef BOOL (WINAPI *demf_t)(HGDIOBJ);
    static void *s_cemf, *s_demf;
    auto pCemf = cached_fn<cemf_t>(&s_cemf, "gdi32", "CloseEnhMetaFile");
    auto pDemf = cached_fn<demf_t>(&s_demf, "gdi32", "DeleteEnhMetaFile");
    for (HDC rdc : rec_dcs) {
        if (rdc && pCemf) {
            HGDIOBJ h = pCemf(rdc);
            if (h && pDemf) pDemf(h);
        }
    }
    for (HGDIOBJ h : pages) {
        if (h && pDemf) pDemf(h);
    }
}

void prune_stale_spool_docs()
{
    std::vector<std::pair<HANDLE, uint64_t>> snap;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        if (g_emf_spools.empty()) return;
        if (!tt::try_vec_grow(snap, g_emf_spools.size())) return;
        for (const auto &kv : g_emf_spools) snap.push_back({ kv.first, kv.second.gen });
    }
    std::vector<std::pair<HANDLE, uint64_t>> dead;
    for (const auto &p : snap) {
        if (!is_valid_spool_handle(p.first)) {
            if (!tt::try_vec_grow(dead, dead.size() + 1u)) break;
            dead.push_back(p);
        }
    }
    if (dead.empty()) return;
    std::vector<HGDIOBJ> to_del_pages;
    std::vector<HDC> to_del_dcs;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        for (const auto &p : dead) {
            auto it = g_emf_spools.find(p.first);
            if (it == g_emf_spools.end() || it->second.gen != p.second) continue;
            size_t need_pages = 0;
            if ((it->second.active_rec_dc && !tt::try_vec_grow(to_del_dcs, to_del_dcs.size() + 1u)) ||
                !tt::checked_add(to_del_pages.size(), it->second.pages.size(), &need_pages) ||
                !tt::try_vec_grow(to_del_pages, need_pages))
                break;
            if (it->second.active_rec_dc) to_del_dcs.push_back(it->second.active_rec_dc);
            for (HGDIOBJ pg : it->second.pages) to_del_pages.push_back(pg);
            g_emf_spools.erase(it);
        }
    }
    destroy_emf_handles(to_del_pages, to_del_dcs);
}

/* ---- Snapshot guest DEVMODEW/DEVMODEA safely (TOCTOU-proof) ---- */
bool probe_and_snapshot_devmode(const void *pdm, bool wide, std::vector<uint8_t> &out)
{
    out.clear();
    if (!pdm) return true;
    constexpr size_t MIN_DM_W = 72; /* offsetof(dmSize)=68 + dmSize(2) + dmDriverExtra(2) */
    constexpr size_t MIN_DM_A = 40; /* offsetof(dmSize)=36 + dmSize(2) + dmDriverExtra(2) */
    size_t hdr_min = wide ? MIN_DM_W : MIN_DM_A;
    size_t sz_off  = wide ? 68u : 36u;

    uint8_t hdr[72] = {};
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_read_range(pdm, hdr_min, &st)) {
        tt_set_last_error(probe_err(st));
        return false;
    }
    if (!tt_peek_copy(hdr, pdm, hdr_min)) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    WORD dmSize = 0, dmExtra = 0;
    memcpy(&dmSize, hdr + sz_off, 2);
    memcpy(&dmExtra, hdr + sz_off + 2, 2);
    if (dmSize < hdr_min) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    size_t total = (size_t)dmSize + (size_t)dmExtra;
    if (!tt_probe_read_range(pdm, total, &st)) {
        tt_set_last_error(probe_err(st));
        return false;
    }
    if (!tt::try_vec_grow(out, total)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    out.resize(total);
    if (!tt_peek_copy(out.data(), pdm, total)) {
        out.clear();
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    /* Pin validated dmSize / dmDriverExtra to eliminate TOCTOU. */
    memcpy(out.data() + sz_off, &dmSize, 2);
    memcpy(out.data() + sz_off + 2, &dmExtra, 2);
    return true;
}

/* ---- Enumerate loaded font UFIs for GdiQueryFonts / GetProcessSessionFonts ---- */
struct enum_ufi_ctx {
    std::vector<UNIVERSAL_FONT_ID_> ufis;
    std::unordered_map<std::u16string, uint32_t> seen;
};

static WINAPI int enum_ufi_cb(const void *elf, const void *ntm, DWORD font_type, LPARAM lparam)
{
    (void)ntm; (void)font_type;
    auto *ctx = (enum_ufi_ctx *)lparam;
    if (!ctx || !elf) return 0;
    const LOGFONTW_ *lf = (const LOGFONTW_ *)elf;
    size_t len = 0;
    while (len < 32 && lf->lfFaceName[len]) len++;
    if (!len) return 1;
    std::u16string face = lower_u16(std::u16string((const char16_t *)lf->lfFaceName, len));
    if (ctx->seen.find(face) == ctx->seen.end()) {
        uint32_t idx = (uint32_t)(ctx->ufis.size() + 1);
        ctx->seen[face] = idx;
        UNIVERSAL_FONT_ID_ ufi;
        ufi.CheckSum = fnv1a_u16(face);
        ufi.Index = idx;
        ctx->ufis.push_back(ufi);
    }
    return 1;
}

std::vector<UNIVERSAL_FONT_ID_> collect_system_font_ufis()
{
    typedef HDC (WINAPI *ccd_t)(HDC);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    typedef int (WINAPI *effw_t)(HDC, const LOGFONTW_ *, int (WINAPI *)(const void *, const void *, DWORD, LPARAM), LPARAM, DWORD);
    static void *s_ccd, *s_ddc, *s_effw;
    auto pCcd = cached_fn<ccd_t>(&s_ccd, "gdi32", "CreateCompatibleDC");
    auto pDdc = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC");
    auto pEffw = cached_fn<effw_t>(&s_effw, "gdi32", "EnumFontFamiliesExW");
    enum_ufi_ctx ctx;
    if (pCcd && pDdc && pEffw) {
        HDC hdc = pCcd(nullptr);
        if (hdc) {
            LOGFONTW_ lf = {};
            lf.lfCharSet = 1 /* DEFAULT_CHARSET */;
            pEffw(hdc, &lf, enum_ufi_cb, (LPARAM)&ctx, 0);
            pDdc(hdc);
        }
    }
    if (ctx.ufis.empty()) {
        UNIVERSAL_FONT_ID_ def_ufi = { fnv1a_u16(u"system"), 1u };
        ctx.ufis.push_back(def_ufi);
    }
    return ctx.ufis;
}

/* ---- Shared GetStringBitmap implementation (host UTF-16 input, guest output) ---- */
UINT get_string_bitmap_impl(HDC hdc, const WCHAR *text, size_t text_len, UINT cjSize, BYTE *lpSB)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if (!text || text_len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (text_len > (size_t)INT_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    typedef BOOL (WINAPI *gtep_t)(HDC, LPCWSTR, int, SIZE *);
    typedef HDC (WINAPI *ccd_t)(HDC);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
    typedef BOOL (WINAPI *do_t)(HGDIOBJ);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef BOOL (WINAPI *eto_t)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const int *);
    typedef COLORREF (WINAPI *stc_t)(HDC, COLORREF);
    typedef int (WINAPI *sbm_t)(HDC, int);
    static void *s_gtep, *s_ccd, *s_ddc, *s_so, *s_do, *s_cdib, *s_eto, *s_stc, *s_sbc, *s_sbm;
    auto pGtep = cached_fn<gtep_t>(&s_gtep, "gdi32", "GetTextExtentPoint32W");
    SIZE sz = {};
    if (!pGtep || !pGtep(hdc, text, (int)text_len, &sz)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    int w = std::max<int>((int)sz.cx, 1);
    int h = std::max<int>((int)sz.cy, 1);
    size_t row_bytes = ((size_t)w + 7u) / 8u;
    size_t bits_bytes = 0, need = 0;
    if (!tt::checked_mul(row_bytes, (size_t)h, &bits_bytes) ||
        !tt::checked_add(sizeof(STRINGBITMAP_HDR_), bits_bytes, &need) ||
        need > UINT_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (!lpSB || cjSize == 0) {
        return (UINT)need;
    }
    if (cjSize < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(lpSB, need, &st)) {
        tt_set_last_error(probe_err(st));
        return 0;
    }

    std::unique_ptr<uint8_t[]> out(new (std::nothrow) uint8_t[need]());
    if (!out) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    STRINGBITMAP_HDR_ hdr = { (UINT)w, (UINT)h };
    memcpy(out.get(), &hdr, sizeof hdr);

    /* Render string into a temporary 32-bpp DIB section to populate real 1-bpp pixels. */
    auto pCcd  = cached_fn<ccd_t>(&s_ccd, "gdi32", "CreateCompatibleDC");
    auto pDdc  = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC");
    auto pSo   = cached_fn<so_t>(&s_so, "gdi32", "SelectObject");
    auto pDo   = cached_fn<do_t>(&s_do, "gdi32", "DeleteObject");
    auto pCdib = cached_fn<cdib_t>(&s_cdib, "gdi32", "CreateDIBSection");
    auto pEto  = cached_fn<eto_t>(&s_eto, "gdi32", "ExtTextOutW");
    auto pStc  = cached_fn<stc_t>(&s_stc, "gdi32", "SetTextColor");
    auto pSbc  = cached_fn<stc_t>(&s_sbc, "gdi32", "SetBkColor");
    auto pSbm  = cached_fn<sbm_t>(&s_sbm, "gdi32", "SetBkMode");

    HGDIOBJ cur_font = nullptr;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (dc) cur_font = dc->s.font;
    }
    if (pCcd && pDdc && pSo && pDo && pCdib && pEto && pStc && pSbc && pSbm) {
        HDC mdc = pCcd(nullptr);
        if (mdc) {
            BIH bi = {};
            bi.biSize = sizeof(BIH);
            bi.biWidth = w;
            bi.biHeight = -h; /* top-down */
            bi.biPlanes = 1;
            bi.biBitCount = 32;
            bi.biCompression = 0; /* BI_RGB */
            void *bits = nullptr;
            size_t dib_px = 0, dib_bytes = 0;
            HANDLE hbm = (tt::checked_mul((size_t)w, (size_t)h, &dib_px) && tt::checked_mul(dib_px, (size_t)4u, &dib_bytes))
                             ? pCdib(mdc, &bi, 0, &bits, nullptr, 0)
                             : nullptr;
            if (hbm) {
                if (bits) {
                    HGDIOBJ old_bm = pSo(mdc, hbm);
                    HGDIOBJ old_f = cur_font ? pSo(mdc, cur_font) : nullptr;
                    memset(bits, 0, dib_bytes);
                    pSbm(mdc, 2 /* OPAQUE */);
                    pSbc(mdc, 0x00000000u);
                    pStc(mdc, 0x00FFFFFFu);
                    RECT rc = { 0, 0, w, h };
                    pEto(mdc, 0, 0, 2 /* ETO_OPAQUE */, &rc, text, (UINT)text_len, nullptr);
                    const uint32_t *px = (const uint32_t *)bits;
                    uint8_t *dst = out.get() + sizeof(STRINGBITMAP_HDR_);
                    for (int y = 0; y < h; y++) {
                        const uint32_t *row = px + (size_t)y * (size_t)w;
                        uint8_t *drow = dst + (size_t)y * row_bytes;
                        for (int x = 0; x < w; x++) {
                            uint32_t c = row[x] & 0x00FFFFFFu;
                            if (c != 0) drow[x >> 3] |= (uint8_t)(0x80u >> (x & 7));
                        }
                    }
                    if (old_f) pSo(mdc, old_f);
                    pSo(mdc, old_bm);
                }
                pDo(hbm);
            }
            pDdc(mdc);
        }
    }

    memcpy(lpSB, out.get(), need);
    return (UINT)need;
}

/* ---- Big-endian readers for OpenType ItemVariationStore ---- */
inline uint16_t be16(const uint8_t *p) { return tt_rd16_be(p); }
inline int16_t sbe16(const uint8_t *p) { return (int16_t)tt_rd16_be(p); }
inline uint32_t be32(const uint8_t *p) { return tt_rd32_be(p); }

/* ---- Shared EMF record validation ---- */
bool validate_emr_snapshot(const void *pht, const void *pmr, DWORD *type_out, DWORD *size_out)
{
    if (!pmr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (pht && !tt_probe_read_range(pht, sizeof(HGDIOBJ), &st)) {
        tt_set_last_error(probe_err(st));
        return false;
    }
    EMR_HDR_ hdr = {};
    if (!tt_probe_read_val((const EMR_HDR_ *)pmr, &hdr, &st)) {
        tt_set_last_error(probe_err(st));
        return false;
    }
    DWORD iType = hdr.iType;
    DWORD nSize = hdr.nSize;
    /* EMR_MIN = 1 (EMR_HEADER), EMR_MAX = 122 (EMR_RESERVED_122) */
    if (iType < 1u || iType > 122u) return false;
    if (nSize < 8u || (nSize & 3u) != 0u) return false;
    if (!tt_probe_read_range(pmr, nSize, &st)) {
        tt_set_last_error(probe_err(st));
        return false;
    }
    /* Snapshot up to 88-byte prefix once (eliminates TOCTOU on record header fields). */
    uint8_t prefix[sizeof(ENHMETAHEADER_MIN_)] = {};
    size_t pref_len = std::min<size_t>(nSize, sizeof(prefix));
    memcpy(prefix, pmr, pref_len);
    memcpy(prefix, &iType, 4);
    memcpy(prefix + 4, &nSize, 4);
    /* Per-record minimum size and structural sanity checks. */
    switch (iType) {
    case 1u: { /* EMR_HEADER */
        if (nSize < sizeof(ENHMETAHEADER_MIN_)) return false;
        ENHMETAHEADER_MIN_ emh = {};
        memcpy(&emh, prefix, sizeof emh);
        if (emh.dSignature != EMF_SIGNATURE_) return false;
        if (emh.nBytes < nSize || emh.nRecords == 0) return false;
        if (emh.nDescription > 0) {
            if (emh.offDescription < sizeof(ENHMETAHEADER_MIN_) ||
                (uint64_t)emh.offDescription + (uint64_t)emh.nDescription * 2u > nSize)
                return false;
        }
        break;
    }
    case 14u: /* EMR_EOF */
        if (nSize < 20u) return false;
        break;
    case 9u: case 10u: case 11u: case 12u: /* SETWINDOW/VIEWPORT EXT/ORG */
        if (nSize < 16u) return false;
        break;
    case 37u: case 40u: /* SELECTOBJECT, DELETEOBJECT */
        if (nSize < 12u) return false;
        break;
    case 38u: /* CREATEPEN */
        if (nSize < 28u) return false;
        break;
    case 39u: /* CREATEBRUSHINDIRECT */
        if (nSize < 24u) return false;
        break;
    case 83u: case 84u: /* EXTTEXTOUTA / EXTTEXTOUTW */
        if (nSize < 76u) return false;
        break;
    case 2u: case 3u: case 4u: case 5u: case 6u: { /* POLYBEZIER..POLYLINETO (32-bit POINTL) */
        if (nSize < 28u) return false;
        DWORD cptl = 0;
        memcpy(&cptl, prefix + 24, 4);
        if (28ull + (uint64_t)cptl * 8ull > nSize) return false;
        break;
    }
    case 85u: case 86u: case 87u: case 88u: case 89u: { /* POLY*16 (16-bit POINTS) */
        if (nSize < 28u) return false;
        DWORD cpts = 0;
        memcpy(&cpts, prefix + 24, 4);
        if (28ull + (uint64_t)cpts * 4ull > nSize) return false;
        break;
    }
    default:
        break;
    }
    if (type_out) *type_out = iType;
    if (size_out) *size_out = nSize;
    return true;
}

/* ---- Shared DeviceCapabilitiesEx implementation ---- */
int device_caps_ex_impl(const std::u16string &device, WORD cap, void *out, const std::vector<uint8_t> &dm_bytes, bool wide)
{
    if (device.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    typedef int (WINAPI *dcw_t)(LPCWSTR, LPCWSTR, WORD, LPWSTR, const void *);
    typedef int (WINAPI *dca_t)(LPCSTR, LPCSTR, WORD, LPSTR, const void *);
    static void *s_dcw, *s_dca;
    auto pDcw = cached_fn<dcw_t>(&s_dcw, "winspool.drv", "DeviceCapabilitiesW");
    auto pDca = cached_fn<dca_t>(&s_dca, "winspool.drv", "DeviceCapabilitiesA");
    const void *dm_ptr = dm_bytes.empty() ? nullptr : dm_bytes.data();

    std::string dev_a;
    if (!wide) dev_a = u16_to_acp(device);

    /* Query first with out=NULL so we know exact output buffer byte count before probing guest out. */
    int cnt = wide ? (pDcw ? pDcw((LPCWSTR)device.c_str(), nullptr, cap, nullptr, dm_ptr) : -1)
                   : (pDca ? pDca(dev_a.c_str(), nullptr, cap, nullptr, dm_ptr) : -1);
    if (cnt < 0 || !out) return cnt;

    size_t out_bytes = 0;
    size_t char_sz = wide ? sizeof(WCHAR) : sizeof(char);
    size_t elem_sz = 0;
    switch (cap) {
    case 2:  /* DC_PAPERS: WORD[cnt] */
    case 6:  /* DC_BINS: WORD[cnt] */
        elem_sz = sizeof(WORD);
        break;
    case 3:  /* DC_PAPERSIZE: POINT[cnt] */
    case 13: /* DC_ENUMRESOLUTIONS: LONG[2 * cnt] */
        elem_sz = 2u * sizeof(LONG);
        break;
    case 12: /* DC_BINNAMES: char/WCHAR[24 * cnt] */
        elem_sz = 24u * char_sz;
        break;
    case 16: /* DC_PAPERNAMES: char/WCHAR[64 * cnt] */
    case 29: /* DC_MEDIAREADY: char/WCHAR[64 * cnt] */
        elem_sz = 64u * char_sz;
        break;
    case 33: /* DC_NUP: DWORD[cnt] */
        elem_sz = sizeof(DWORD);
        break;
    default:
        elem_sz = 0;
        break;
    }
    if (elem_sz && !tt::checked_mul((size_t)cnt, elem_sz, &out_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return -1;
    }

    if (out_bytes > 0) {
        NTSTATUS st = ST_SUCCESS_;
        if (!tt_probe_write_range(out, out_bytes, &st)) {
            tt_set_last_error(probe_err(st));
            return -1;
        }
        if (!tt::try_alloc_probe(out_bytes)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return -1;
        }
        std::vector<uint8_t> tmp(out_bytes, 0);
        int r = wide ? pDcw((LPCWSTR)device.c_str(), nullptr, cap, (LPWSTR)tmp.data(), dm_ptr)
                     : pDca(dev_a.c_str(), nullptr, cap, (LPSTR)tmp.data(), dm_ptr);
        if (r >= 0 && !tt_probe_poke_copy(out, tmp.data(), out_bytes)) {
            tt_set_last_error(ERROR_NOACCESS);
            return -1;
        }
        return r;
    }
    return cnt;
}

/* ---- Shared script/EMF playback helper ---- */
BOOL play_emf_bytes_on_dc(HDC hdc, const uint8_t *buf, size_t len)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (len == 0) return TRUE;
    if (len < sizeof(ENHMETAHEADER_MIN_)) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    ENHMETAHEADER_MIN_ emh = {};
    memcpy(&emh, buf, sizeof emh);
    if (emh.iType != 1u || emh.dSignature != EMF_SIGNATURE_) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    typedef HGDIOBJ (WINAPI *semfb_t)(UINT, const BYTE *);
    typedef BOOL (WINAPI *pemf_t)(HDC, HGDIOBJ, const RECT *);
    typedef BOOL (WINAPI *demf_t)(HGDIOBJ);
    static void *s_semfb, *s_pemf, *s_demf;
    auto pSemfb = cached_fn<semfb_t>(&s_semfb, "gdi32", "SetEnhMetaFileBits");
    auto pPemf  = cached_fn<pemf_t>(&s_pemf, "gdi32", "PlayEnhMetaFile");
    auto pDemf  = cached_fn<demf_t>(&s_demf, "gdi32", "DeleteEnhMetaFile");
    if (!pSemfb || !pPemf || !pDemf) return FALSE;
    HGDIOBJ hemf = pSemfb((UINT)len, buf);
    if (!hemf) return FALSE;
    RECT rc = emh.rclBounds;
    if (rc.right <= rc.left || rc.bottom <= rc.top) rc = { 0, 0, 100, 100 };
    BOOL ok = pPemf(hdc, hemf, &rc);
    pDemf(hemf);
    return ok;
}

/* ---- Create an empty valid EMF page handle ---- */
HGDIOBJ create_empty_emf_page()
{
    typedef HDC (WINAPI *cemfw_t)(HDC, LPCWSTR, const RECT *, LPCWSTR);
    typedef HGDIOBJ (WINAPI *clsemf_t)(HDC);
    static void *s_cemfw, *s_clsemf;
    auto pCemfw  = cached_fn<cemfw_t>(&s_cemfw, "gdi32", "CreateEnhMetaFileW");
    auto pClsemf = cached_fn<clsemf_t>(&s_clsemf, "gdi32", "CloseEnhMetaFile");
    if (!pCemfw || !pClsemf) return nullptr;
    RECT frame = { 0, 0, 21590, 27940 }; /* Letter in 0.01 mm */
    HDC rdc = pCemfw(nullptr, nullptr, &frame, nullptr);
    if (!rdc) return nullptr;
    return pClsemf(rdc);
}

} // anonymous namespace

/* ============================================================================
 * Group A: Fonts, EUDC, Glyphs, Font Tracking & Enumeration (29 exports)
 * ============================================================================ */

/* _AddFontResourceTracking@8 */
static WINAPI ULONG tt_AddFontResourceTracking(LPCSTR lpString, int unknown)
{
    std::string a;
    if (!read_guest_cstr(lpString, a) || a.empty()) {
        if (lpString && a.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::u16string w = acp_to_u16(a);
    if (w.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    typedef int (WINAPI *afrew_t)(LPCWSTR, DWORD, void *);
    static void *s_afrew;
    auto pAfrew = cached_fn<afrew_t>(&s_afrew, "gdi32", "AddFontResourceExW");
    int added = pAfrew ? pAfrew((LPCWSTR)w.c_str(), 0, nullptr) : 0;
    if (added <= 0) return 0;

    std::u16string key = lower_u16(w);
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_font_tracking.find(key);
        if (it == g_font_tracking.end()) {
            if (tt::try_hash_insert_probe(g_font_tracking))
                it = g_font_tracking.emplace(std::move(key), font_track_entry{}).first;
        }
        if (it != g_font_tracking.end()) {
            auto &e = it->second;
            e.orig_path = std::move(w);
            e.ref_count++;
            e.added_faces = added;
            e.flags = unknown;
        }
    }
    __atomic_add_fetch(&g_font_query_ts, 1, __ATOMIC_ACQ_REL);
    return (ULONG)added;
}

/* _RemoveFontResourceTracking@8 */
static WINAPI BOOL tt_RemoveFontResourceTracking(LPCSTR lpString, int unknown)
{
    (void)unknown;
    std::string a;
    if (!read_guest_cstr(lpString, a) || a.empty()) {
        if (lpString && a.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string w = acp_to_u16(a);
    if (w.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string key = lower_u16(w);
    bool was_tracked = false;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_font_tracking.find(key);
        if (it != g_font_tracking.end()) {
            was_tracked = true;
            if (it->second.ref_count > 1) it->second.ref_count--;
            else g_font_tracking.erase(it);
        }
    }
    typedef BOOL (WINAPI *rfrew_t)(LPCWSTR, DWORD, void *);
    static void *s_rfrew;
    auto pRfrew = cached_fn<rfrew_t>(&s_rfrew, "gdi32", "RemoveFontResourceExW");
    BOOL ok = pRfrew ? pRfrew((LPCWSTR)w.c_str(), 0, nullptr) : FALSE;
    if (ok || was_tracked) {
        __atomic_add_fetch(&g_font_query_ts, 1, __ATOMIC_ACQ_REL);
        return TRUE;
    }
    return FALSE;
}

/* _AnyLinkedFonts@0 */
static WINAPI BOOL tt_AnyLinkedFonts(void)
{
    /* Win11 26100 ships with system font links (FontLink\SystemLink) active. */
    return TRUE;
}

/* _EudcLoadLinkW@16 */
static WINAPI BOOL tt_EudcLoadLinkW(LPCWSTR lpBaseFaceName, LPCWSTR lpEudcFontPath, int iPriority, int iFontLinkType)
{
    std::u16string base_face, eudc_path;
    if (!read_guest_wstr(lpBaseFaceName, base_face, true)) return FALSE;
    if (!read_guest_wstr(lpEudcFontPath, eudc_path, false)) return FALSE;
    if (eudc_path.empty() || iPriority < 0 || iFontLinkType < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string base_lo = lower_u16(base_face);
    std::u16string path_lo = lower_u16(eudc_path);

    /* Fast path: updating an existing (base, path) link avoids reloading the GDI font resource. */
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        for (auto &e : g_eudc_links) {
            if (e.base_lower == base_lo && e.path_lower == path_lo) {
                e.priority = iPriority;
                e.link_type = iFontLinkType;
                ULONG new_ts = __atomic_add_fetch(&g_eudc_timestamp, 1u, __ATOMIC_ACQ_REL);
                if (!base_lo.empty()) {
                    auto tit = g_eudc_face_ts.find(base_lo);
                    if (tit != g_eudc_face_ts.end()) tit->second = new_ts;
                    else if (tt::try_hash_insert_probe(g_eudc_face_ts)) g_eudc_face_ts.emplace(std::move(base_lo), new_ts);
                }
                return TRUE;
            }
        }
    }

    /* New link: load the EUDC font file into GDI outside g_font_emf_lock. */
    typedef int (WINAPI *afrew_t)(LPCWSTR, DWORD, void *);
    static void *s_afrew;
    auto pAfrew = cached_fn<afrew_t>(&s_afrew, "gdi32", "AddFontResourceExW");
    tt_set_last_error(0);
    bool loaded = pAfrew && (pAfrew((LPCWSTR)eudc_path.c_str(), 0x10 /* FR_PRIVATE */, nullptr) > 0);
    if (!loaded) {
        if (tt_get_last_error() == 0) tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    eudc_link_entry new_entry;
    new_entry.base_lower = base_lo;
    new_entry.path_lower = path_lo;
    new_entry.orig_path = eudc_path;
    new_entry.priority = iPriority;
    new_entry.link_type = iFontLinkType;
    new_entry.loaded_in_gdi = true;
    bool raced_existing = false;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        for (auto &e : g_eudc_links) {
            if (e.base_lower == base_lo && e.path_lower == path_lo) {
                e.priority = iPriority;
                e.link_type = iFontLinkType;
                raced_existing = true;
                break;
            }
        }
        if (!raced_existing) {
            if (!tt::try_vec_grow(g_eudc_links, g_eudc_links.size() + 1u)) {
                oom = true;
            } else {
                g_eudc_links.push_back(std::move(new_entry));
            }
        }
        if (!oom) {
            ULONG new_ts = __atomic_add_fetch(&g_eudc_timestamp, 1u, __ATOMIC_ACQ_REL);
            if (!base_lo.empty()) {
                auto tit = g_eudc_face_ts.find(base_lo);
                if (tit != g_eudc_face_ts.end()) tit->second = new_ts;
                else if (tt::try_hash_insert_probe(g_eudc_face_ts)) g_eudc_face_ts.emplace(std::move(base_lo), new_ts);
            }
        }
    }
    /* If another thread inserted the same link concurrently (or OOM), release our duplicate load. */
    if (raced_existing || oom) {
        typedef BOOL (WINAPI *rfrew_t)(LPCWSTR, DWORD, void *);
        static void *s_rfrew;
        auto pRfrew = cached_fn<rfrew_t>(&s_rfrew, "gdi32", "RemoveFontResourceExW");
        if (pRfrew) pRfrew((LPCWSTR)eudc_path.c_str(), 0x10 /* FR_PRIVATE */, nullptr);
        if (oom) { tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    }
    return TRUE;
}

/* _EudcUnloadLinkW@8 */
static WINAPI BOOL tt_EudcUnloadLinkW(LPCWSTR lpBaseFaceName, LPCWSTR lpEudcFontPath)
{
    std::u16string base_face, eudc_path;
    if (!read_guest_wstr(lpBaseFaceName, base_face, true)) return FALSE;
    if (!read_guest_wstr(lpEudcFontPath, eudc_path, false)) return FALSE;
    if (eudc_path.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string base_lo = lower_u16(base_face);
    std::u16string path_lo = lower_u16(eudc_path);
    bool found = false;
    bool loaded_in_gdi = false;
    std::u16string orig_path;
    ULONG new_ts = 0;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        for (auto it = g_eudc_links.begin(); it != g_eudc_links.end(); ++it) {
            if (it->base_lower == base_lo && it->path_lower == path_lo) {
                found = true;
                loaded_in_gdi = it->loaded_in_gdi;
                orig_path = std::move(it->orig_path);
                g_eudc_links.erase(it);
                break;
            }
        }
        if (found) {
            new_ts = __atomic_add_fetch(&g_eudc_timestamp, 1u, __ATOMIC_ACQ_REL);
            if (!base_lo.empty()) {
                auto tit = g_eudc_face_ts.find(base_lo);
                if (tit != g_eudc_face_ts.end()) tit->second = new_ts;
                else if (tt::try_hash_insert_probe(g_eudc_face_ts)) g_eudc_face_ts.emplace(std::move(base_lo), new_ts);
            }
        }
    }
    if (!found) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (loaded_in_gdi) {
        typedef BOOL (WINAPI *rfrew_t)(LPCWSTR, DWORD, void *);
        static void *s_rfrew;
        auto pRfrew = cached_fn<rfrew_t>(&s_rfrew, "gdi32", "RemoveFontResourceExW");
        if (pRfrew) pRfrew((LPCWSTR)orig_path.c_str(), 0x10 /* FR_PRIVATE */, nullptr);
    }
    return TRUE;
}

/* _GdiAddFontResourceW@12 */
static WINAPI int tt_GdiAddFontResourceW(LPCWSTR pwszFilename, DWORD fl, void *pdv)
{
    std::u16string w;
    if (!read_guest_wstr(pwszFilename, w, false)) return 0;
    if (w.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (pdv) {
        DESIGNVECTOR_HDR_ dvh = {};
        NTSTATUS st = ST_SUCCESS_;
        if (!tt_probe_read_val((const DESIGNVECTOR_HDR_ *)pdv, &dvh, &st)) {
            tt_set_last_error(probe_err(st));
            return 0;
        }
        if (dvh.dvReserved != STAMP_DESIGNVECTOR_ || dvh.dvNumAxes > 16u) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        size_t dv_bytes = sizeof(DESIGNVECTOR_HDR_) + (size_t)dvh.dvNumAxes * sizeof(LONG);
        if (!tt_probe_read_range(pdv, dv_bytes, &st)) {
            tt_set_last_error(probe_err(st));
            return 0;
        }
    }
    typedef int (WINAPI *afrew_t)(LPCWSTR, DWORD, void *);
    static void *s_afrew;
    auto pAfrew = cached_fn<afrew_t>(&s_afrew, "gdi32", "AddFontResourceExW");
    int added = pAfrew ? pAfrew((LPCWSTR)w.c_str(), fl & 0x30u /* FR_PRIVATE | FR_NOT_ENUM */, nullptr) : 0;
    if (added > 0) {
        if (is_unc_path_u16(w)) {
            std::u16string key = lower_u16(w);
            tt::SysvScopedLock l(g_font_emf_lock);
            auto it = g_font_tracking.find(key);
            if (it == g_font_tracking.end()) {
                if (tt::try_hash_insert_probe(g_font_tracking))
                    it = g_font_tracking.emplace(std::move(key), font_track_entry{}).first;
            }
            if (it != g_font_tracking.end()) {
                auto &e = it->second;
                e.orig_path = std::move(w);
                e.ref_count++;
                e.added_faces = added;
                e.flags = (int)(fl & 0x30u);
            }
        }
        __atomic_add_fetch(&g_font_query_ts, 1, __ATOMIC_ACQ_REL);
    }
    return added;
}

/* _GdiAddInitialFonts@0 */
static WINAPI BOOL tt_GdiAddInitialFonts(void)
{
    gdi_text_init();
    __atomic_store_n(&g_initial_fonts_ready, 1, __ATOMIC_RELEASE);
    return TRUE;
}

/* _GdiConsoleTextOut@16 */
static WINAPI BOOL tt_GdiConsoleTextOut(HDC hdc, const void *lpto, UINT nStrings, const RECT *rclBounds)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    RECT bounds = {};
    if (rclBounds && !tt_probe_read_val(rclBounds, &bounds, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    if (nStrings == 0) return TRUE;
    size_t arr_bytes = 0;
    if (!lpto || !tt::checked_mul((size_t)nStrings, sizeof(POLYTEXTW_GDI_), &arr_bytes)) {
        tt_set_last_error(!lpto ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_probe_read_range(lpto, arr_bytes, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    /* Snapshot entire POLYTEXTW array once (zero TOCTOU, fallible). */
    std::unique_ptr<POLYTEXTW_GDI_[]> items(new (std::nothrow) POLYTEXTW_GDI_[nStrings]);
    if (!items) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_peek_copy(items.get(), lpto, arr_bytes)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }

    struct snap_item {
        int x, y;
        UINT flags;
        RECT rcl;
        UINT n;
        std::unique_ptr<WCHAR[]> chars;
        std::unique_ptr<int[]> dx;
    };
    std::unique_ptr<snap_item[]> snaps(new (std::nothrow) snap_item[nStrings]);
    if (!snaps) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (UINT i = 0; i < nStrings; i++) {
        const auto &pt = items[i];
        snap_item &si = snaps[i];
        si.x = pt.x;
        si.y = pt.y;
        si.flags = pt.uiFlags;
        si.rcl = pt.rcl;
        si.n = pt.n;
        if (pt.n > 0) {
            if (!pt.lpstr) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            size_t str_bytes = 0;
            if (!tt::checked_mul((size_t)pt.n, sizeof(WCHAR), &str_bytes)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            if (!tt_probe_read_range(pt.lpstr, str_bytes, &st)) {
                tt_set_last_error(probe_err(st));
                return FALSE;
            }
            si.chars.reset(new (std::nothrow) WCHAR[pt.n]);
            if (!si.chars) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            if (!tt_peek_copy(si.chars.get(), pt.lpstr, str_bytes)) {
                tt_set_last_error(ERR_NOACCESS_);
                return FALSE;
            }
            if (pt.pdx) {
                size_t dx_cnt = 0, dx_bytes = 0;
                size_t mult = (pt.uiFlags & 0x2000u /* ETO_PDY */) ? 2u : 1u;
                if (!tt::checked_mul((size_t)pt.n, mult, &dx_cnt) ||
                    !tt::checked_mul(dx_cnt, sizeof(int), &dx_bytes)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                if (!tt_probe_read_range(pt.pdx, dx_bytes, &st)) {
                    tt_set_last_error(probe_err(st));
                    return FALSE;
                }
                si.dx.reset(new (std::nothrow) int[dx_cnt]);
                if (!si.dx) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                if (!tt_peek_copy(si.dx.get(), pt.pdx, dx_bytes)) {
                    tt_set_last_error(ERR_NOACCESS_);
                    return FALSE;
                }
            }
        }
    }

    typedef BOOL (WINAPI *eto_t)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const int *);
    static void *s_eto;
    auto pEto = cached_fn<eto_t>(&s_eto, "gdi32", "ExtTextOutW");
    if (!pEto) return FALSE;
    for (UINT i = 0; i < nStrings; i++) {
        const auto &si = snaps[i];
        const RECT *rc_use = (si.flags & 0x6u /* ETO_OPAQUE | ETO_CLIPPED */) ? &si.rcl : nullptr;
        if (!pEto(hdc, si.x, si.y, si.flags, rc_use,
                  si.n ? si.chars.get() : (LPCWSTR)u"",
                  si.n,
                  si.dx.get())) {
            return FALSE;
        }
    }
    return TRUE;
}

/* _GdiGetVariationStoreDelta@24 — real OpenType ItemVariationStore (Format 1) delta evaluator */
static WINAPI int tt_GdiGetVariationStoreDelta(const void *pVarStore, DWORD cbVarStore,
                                               DWORD outerIndex, DWORD innerIndex,
                                               const int16_t *pNormCoords, DWORD cCoords)
{
    if (!pVarStore || cbVarStore < 8u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_read_range(pVarStore, cbVarStore, &st)) {
        tt_set_last_error(probe_err(st));
        return 0;
    }
    std::unique_ptr<int16_t[]> coords;
    if (cCoords > 0) {
        size_t cb_coords = 0;
        if (!pNormCoords || !tt::checked_mul((size_t)cCoords, sizeof(int16_t), &cb_coords)) {
            tt_set_last_error(!pNormCoords ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        if (!tt_probe_read_range(pNormCoords, cb_coords, &st)) {
            tt_set_last_error(probe_err(st));
            return 0;
        }
        coords.reset(new (std::nothrow) int16_t[cCoords]);
        if (!coords) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        if (!tt_peek_copy(coords.get(), pNormCoords, cb_coords)) {
            tt_set_last_error(ERR_NOACCESS_);
            return 0;
        }
    }
    /* Snapshot entire ItemVariationStore once (zero TOCTOU, fallible). */
    std::unique_ptr<uint8_t[]> store_buf(new (std::nothrow) uint8_t[cbVarStore]);
    if (!store_buf) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (!tt_peek_copy(store_buf.get(), pVarStore, cbVarStore)) {
        tt_set_last_error(ERR_NOACCESS_);
        return 0;
    }
    const uint8_t *store_data = store_buf.get();
    const size_t store_size = cbVarStore;

    uint16_t format = be16(&store_data[0]);
    uint32_t region_list_off = be32(&store_data[2]);
    uint16_t data_count = be16(&store_data[6]);
    if (format != 1u || outerIndex >= data_count) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return 0;
    }
    size_t off_pos = 8u + (size_t)outerIndex * 4u;
    if (off_pos > store_size || store_size - off_pos < 4u) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return 0;
    }
    uint32_t data_off = be32(store_data + off_pos);
    if (data_off == 0 || data_off > store_size || store_size - data_off < 6u ||
        region_list_off > store_size || store_size - region_list_off < 4u) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return 0;
    }

    uint16_t axis_count = be16(store_data + region_list_off);
    uint16_t region_count = be16(store_data + region_list_off + 2u);
    size_t reg_stride = (size_t)axis_count * 6u; /* 3 F2DOT14s per axis */
    if (region_count > 0 && reg_stride > 0 &&
        ((size_t)region_count > (store_size - (size_t)region_list_off - 4u) / reg_stride)) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return 0;
    }

    uint16_t item_count = be16(store_data + data_off);
    uint16_t word_delta_count = be16(store_data + data_off + 2u);
    uint16_t region_idx_count = be16(store_data + data_off + 4u);
    bool long_words = (word_delta_count & 0x8000u) != 0;
    uint16_t word_cnt = (uint16_t)(word_delta_count & 0x7FFFu);
    if (innerIndex >= item_count || word_cnt > region_idx_count) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return 0;
    }

    size_t ridx_off = (size_t)data_off + 6u;
    size_t ridx_bytes = (size_t)region_idx_count * 2u;
    if (ridx_bytes > store_size - ridx_off) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return 0;
    }
    size_t row_bytes = long_words
        ? ((size_t)word_cnt * 4u + (size_t)(region_idx_count - word_cnt) * 2u)
        : ((size_t)word_cnt * 2u + (size_t)(region_idx_count - word_cnt));
    size_t delta_base = ridx_off + ridx_bytes;
    if (row_bytes > 0 && (size_t)innerIndex + 1u > (store_size - delta_base) / row_bytes) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return 0;
    }

    const uint8_t *row_ptr = store_data + delta_base + (size_t)innerIndex * row_bytes;
    double total_delta = 0.0;
    size_t cur = 0;
    for (uint16_t i = 0; i < region_idx_count; i++) {
        int32_t delta = 0;
        if (long_words) {
            if (i < word_cnt) { delta = (int32_t)be32(row_ptr + cur); cur += 4; }
            else { delta = (int32_t)sbe16(row_ptr + cur); cur += 2; }
        } else {
            if (i < word_cnt) { delta = (int32_t)sbe16(row_ptr + cur); cur += 2; }
            else { delta = (int32_t)(int8_t)row_ptr[cur]; cur += 1; }
        }
        uint16_t ridx = be16(store_data + ridx_off + (size_t)i * 2u);
        if (ridx >= region_count) continue;
        const uint8_t *reg = store_data + (size_t)region_list_off + 4u + (size_t)ridx * reg_stride;
        double scalar = 1.0;
        for (uint16_t a = 0; a < axis_count; a++) {
            int16_t start_c = sbe16(reg + (size_t)a * 6u);
            int16_t peak_c  = sbe16(reg + (size_t)a * 6u + 2u);
            int16_t end_c   = sbe16(reg + (size_t)a * 6u + 4u);
            int16_t v = (a < cCoords) ? coords[a] : 0;
            if (peak_c == 0 || v == peak_c) continue;
            if (start_c > peak_c || peak_c > end_c || (start_c < 0 && end_c > 0)) continue;
            if (v <= start_c || v >= end_c) { scalar = 0.0; break; }
            if (v < peak_c) scalar *= (double)(v - start_c) / (double)(peak_c - start_c);
            else            scalar *= (double)(end_c - v) / (double)(end_c - peak_c);
        }
        total_delta += scalar * (double)delta;
    }
    if (total_delta <= (double)INT_MIN) return INT_MIN;
    if (total_delta >= (double)INT_MAX) return INT_MAX;
    return (int)llround(total_delta);
}

/* _GdiLoadType1Fonts@0 */
static WINAPI BOOL tt_GdiLoadType1Fonts(void)
{
    gdi_text_init();
    __atomic_store_n(&g_type1_fonts_ready, 1, __ATOMIC_RELEASE);
    return TRUE;
}

/* _GdiQueryFonts@12 */
static WINAPI int tt_GdiQueryFonts(void *pufiFontList, ULONG nBufferSize, int64_t *pTimeStamp)
{
    if (!pTimeStamp) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(pTimeStamp, sizeof(int64_t), &st)) {
        tt_set_last_error(probe_err(st));
        return -1;
    }
    if (pufiFontList && nBufferSize > 0 && (size_t)nBufferSize > SIZE_MAX / sizeof(UNIVERSAL_FONT_ID_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    std::vector<UNIVERSAL_FONT_ID_> ufis = collect_system_font_ufis();
    int64_t ts = __atomic_load_n(&g_font_query_ts, __ATOMIC_ACQUIRE);
    size_t bytes = 0;
    if (pufiFontList && nBufferSize > 0) {
        size_t to_copy = std::min<size_t>(nBufferSize, ufis.size());
        bytes = to_copy * sizeof(UNIVERSAL_FONT_ID_);
        if (bytes > 0 && !tt_probe_write_range(pufiFontList, bytes, &st)) {
            tt_set_last_error(probe_err(st));
            return -1;
        }
    }
    *pTimeStamp = ts;
    if (bytes > 0) {
        memcpy(pufiFontList, ufis.data(), bytes);
    }
    return (int)ufis.size();
}

/* _GdiSupportsFontChangeEvent@0 */
static WINAPI BOOL tt_GdiSupportsFontChangeEvent(void)
{
    return TRUE;
}

/* _GetCharABCWidthsFloatI@20 */
static WINAPI BOOL tt_GetCharABCWidthsFloatI(HDC hdc, UINT giFirst, UINT cgi, const WORD *pgi, void *pabc)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (cgi == 0) return TRUE;
    size_t out_bytes = 0, abc_bytes = 0;
    if (!pabc || (!pgi && (uint64_t)giFirst + (uint64_t)cgi > 0x10000u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt::checked_mul((size_t)cgi, sizeof(ABCFLOAT_GDI_), &out_bytes) ||
        !tt::checked_mul((size_t)cgi, sizeof(ABC_GDI_), &abc_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(pabc, out_bytes, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    std::unique_ptr<WORD[]> gis;
    if (pgi) {
        size_t in_bytes = 0;
        if (!tt::checked_mul((size_t)cgi, sizeof(WORD), &in_bytes)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_probe_read_range(pgi, in_bytes, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        gis.reset(new (std::nothrow) WORD[cgi]);
        if (!gis) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(gis.get(), pgi, in_bytes)) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
    }
    typedef BOOL (WINAPI *gcabci_t)(HDC, UINT, UINT, const WORD *, ABC_GDI_ *);
    static void *s_gcabci;
    auto pGcabci = cached_fn<gcabci_t>(&s_gcabci, "gdi32", "GetCharABCWidthsI");
    if (!pGcabci) return FALSE;
    std::unique_ptr<ABC_GDI_[]> abcs(new (std::nothrow) ABC_GDI_[cgi]);
    std::unique_ptr<ABCFLOAT_GDI_[]> flt(new (std::nothrow) ABCFLOAT_GDI_[cgi]);
    if (!abcs || !flt) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!pGcabci(hdc, giFirst, cgi, gis.get(), abcs.get()))
        return FALSE;
    for (UINT i = 0; i < cgi; i++) {
        flt[i].abcfA = (float)abcs[i].abcA;
        flt[i].abcfB = (float)abcs[i].abcB;
        flt[i].abcfC = (float)abcs[i].abcC;
    }
    if (!tt_poke_copy(pabc, flt.get(), out_bytes)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}

/* _GetCharWidthWOW@16 */
static WINAPI BOOL tt_GetCharWidthWOW(HDC hdc, UINT iFirstChar, UINT iLastChar, int *lpBuffer)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!lpBuffer || iLastChar < iFirstChar || iLastChar > 0xFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t count = (size_t)(iLastChar - iFirstChar) + 1u;
    if (count > SIZE_MAX / sizeof(int)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t out_bytes = 0;
    if (!tt::checked_mul(count, sizeof(int), &out_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(lpBuffer, out_bytes, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    typedef BOOL (WINAPI *gcw32a_t)(HDC, UINT, UINT, int *);
    static void *s_gcw32a;
    auto pGcw = cached_fn<gcw32a_t>(&s_gcw32a, "gdi32", "GetCharWidth32A");
    if (!pGcw) return FALSE;
    if (!tt::try_alloc_probe(out_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::vector<int> widths(count, 0);
    if (!pGcw(hdc, iFirstChar, iLastChar, widths.data())) return FALSE;
    if (!tt_probe_poke_copy(lpBuffer, widths.data(), out_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* _GetETM@8 */
static WINAPI BOOL tt_GetETM(HDC hdc, void *petm)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!petm) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(petm, sizeof(EXTTEXTMETRIC_GDI_), &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    typedef BOOL (WINAPI *gtmw_t)(HDC, TEXTMETRICW_GDI_ *);
    typedef UINT (WINAPI *gotmw_t)(HDC, UINT, OUTLINETEXTMETRICW_GDI_ *);
    typedef DWORD (WINAPI *gkpw_t)(HDC, DWORD, void *);
    typedef int (WINAPI *gdc_t)(HDC, int);
    static void *s_gtmw, *s_gotmw, *s_gkpw, *s_gdc;
    auto pGtmw  = cached_fn<gtmw_t>(&s_gtmw, "gdi32", "GetTextMetricsW");
    auto pGotmw = cached_fn<gotmw_t>(&s_gotmw, "gdi32", "GetOutlineTextMetricsW");
    auto pGkpw  = cached_fn<gkpw_t>(&s_gkpw, "gdi32", "GetKerningPairsW");
    auto pGdc   = cached_fn<gdc_t>(&s_gdc, "gdi32", "GetDeviceCaps");

    TEXTMETRICW_GDI_ tm = {};
    if (!pGtmw || !pGtmw(hdc, &tm)) return FALSE;
    OUTLINETEXTMETRICW_GDI_ otm = {};
    bool have_otm = pGotmw && pGotmw(hdc, sizeof otm, &otm) >= sizeof otm;
    int dpi_y = pGdc ? pGdc(hdc, 90 /* LOGPIXELSY */) : 96;
    if (dpi_y <= 0) dpi_y = 96;
    DWORD kp = pGkpw ? pGkpw(hdc, 0, nullptr) : 0;

    auto clamp_s16 = [](int64_t v) -> short {
        if (v < INT16_MIN) return INT16_MIN;
        if (v > INT16_MAX) return INT16_MAX;
        return (short)v;
    };

    int em_h = (int)(tm.tmHeight - tm.tmInternalLeading);
    if (em_h <= 0) em_h = (int)tm.tmHeight;
    EXTTEXTMETRIC_GDI_ etm = {};
    etm.emSize = (short)sizeof(EXTTEXTMETRIC_GDI_);
    etm.emPointSize = clamp_s16((int64_t)em_h * 1440 / dpi_y); /* twips */
    etm.emOrientation = 0;
    etm.emMasterHeight = clamp_s16(em_h);
    etm.emMinScale = 1;
    etm.emMaxScale = 1000;
    etm.emMasterUnits = clamp_s16(have_otm && otm.otmEMSquare ? (int64_t)otm.otmEMSquare : 2048);
    etm.emCapHeight = clamp_s16(have_otm && otm.otmsCapEmHeight ? (int64_t)otm.otmsCapEmHeight : (int64_t)tm.tmAscent * 7 / 10);
    etm.emXHeight = clamp_s16(have_otm && otm.otmsXHeight ? (int64_t)otm.otmsXHeight : (int64_t)tm.tmAscent / 2);
    etm.emLowerCaseAscent = clamp_s16(tm.tmAscent);
    etm.emLowerCaseDescent = clamp_s16(tm.tmDescent);
    etm.emSlant = clamp_s16(have_otm ? otm.otmItalicAngle : (tm.tmItalic ? -120 : 0));
    etm.emSuperScript = clamp_s16(have_otm ? otm.otmptSuperscriptOffset.y : (int64_t)tm.tmAscent / 3);
    etm.emSubScript = clamp_s16(have_otm ? -(int64_t)otm.otmptSubscriptOffset.y : -(int64_t)tm.tmDescent / 2);
    etm.emSuperScriptSize = clamp_s16(have_otm && otm.otmptSuperscriptSize.y ? otm.otmptSuperscriptSize.y : (int64_t)em_h * 2 / 3);
    etm.emSubScriptSize = clamp_s16(have_otm && otm.otmptSubscriptSize.y ? otm.otmptSubscriptSize.y : (int64_t)em_h * 2 / 3);
    etm.emUnderlineOffset = clamp_s16(have_otm ? otm.otmsUnderscorePosition : -(int64_t)tm.tmDescent / 2);
    etm.emUnderlineWidth = clamp_s16(have_otm && otm.otmsUnderscoreSize ? otm.otmsUnderscoreSize : std::max<int>(1, em_h / 16));
    etm.emDoubleUpperUnderlineOffset = etm.emUnderlineOffset;
    etm.emDoubleLowerUnderlineOffset = clamp_s16((int64_t)etm.emUnderlineOffset - (int64_t)etm.emUnderlineWidth * 2);
    etm.emDoubleUpperUnderlineWidth = etm.emUnderlineWidth;
    etm.emDoubleLowerUnderlineWidth = etm.emUnderlineWidth;
    etm.emStrikeOutOffset = clamp_s16(have_otm ? otm.otmsStrikeoutPosition : (int64_t)tm.tmAscent / 3);
    etm.emStrikeOutWidth = clamp_s16(have_otm && otm.otmsStrikeoutSize ? (int64_t)otm.otmsStrikeoutSize : std::max<int>(1, em_h / 16));
    etm.emKernPairs = (WORD)std::min<DWORD>(kp, 0xFFFFu);
    etm.emKernTracks = 0;

    memcpy(petm, &etm, sizeof etm);
    return TRUE;
}

/* _GetEUDCTimeStamp@0 */
static WINAPI ULONG tt_GetEUDCTimeStamp(void)
{
    return __atomic_load_n(&g_eudc_timestamp, __ATOMIC_ACQUIRE);
}

/* _GetEUDCTimeStampExW@4 */
static WINAPI ULONG tt_GetEUDCTimeStampExW(LPCWSTR lpBaseFaceName)
{
    if (!lpBaseFaceName) return tt_GetEUDCTimeStamp();
    std::u16string face;
    if (!read_guest_wstr(lpBaseFaceName, face, false)) return 0;
    if (face.empty()) return tt_GetEUDCTimeStamp();
    std::u16string key = lower_u16(face);
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_eudc_face_ts.find(key);
        if (it != g_eudc_face_ts.end()) return it->second;
    }
    return tt_GetEUDCTimeStamp();
}

/* _QueryFontAssocStatus@0 */
extern WINAPI bool tt_acp_dbcs_ms(void);
static WINAPI DWORD tt_QueryFontAssocStatus(void)
{
    /* DBCS code pages enable ANSI+OEM font association; SBCS/UTF-8 locales report 0. */
    return tt_acp_dbcs_ms() ? 0x3u /* ANSI_ASSOC | OEM_ASSOC */ : 0u;
}

/* _GetFontAssocStatus@4 */
static WINAPI DWORD tt_GetFontAssocStatus(HDC hdc)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return tt_QueryFontAssocStatus();
}

/* _GetFontResourceInfo@16 — ANSI counterpart to GetFontResourceInfoW */
static WINAPI BOOL tt_GetFontResourceInfo(LPCSTR lpszFilename, DWORD *cbBuffer, void *lpBuffer, DWORD dwQueryType)
{
    std::string name;
    if (!read_guest_cstr(lpszFilename, name, false) || name.empty()) {
        if (lpszFilename && name.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!cbBuffer) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    DWORD in_cb = 0;
    if (!tt_probe_read_val(cbBuffer, &in_cb, &st) || !tt_probe_write_range(cbBuffer, sizeof(DWORD), &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }

    auto emit_bytes = [&](const void *src, DWORD bytes) -> BOOL {
        if (!lpBuffer || in_cb == 0) {
            *cbBuffer = bytes;
            return TRUE;
        }
        if (in_cb < bytes) {
            *cbBuffer = bytes;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        NTSTATUS wst = ST_SUCCESS_;
        if (!tt_probe_write_range(lpBuffer, bytes, &wst)) {
            tt_set_last_error(probe_err(wst));
            return FALSE;
        }
        memcpy(lpBuffer, src, bytes);
        *cbBuffer = bytes;
        return TRUE;
    };

    switch (dwQueryType) {
    case 0u: { /* QFR_NUMFONTS */
        DWORD n = 1u;
        return emit_bytes(&n, sizeof n);
    }
    case 1u: /* QFR_DESCRIPTION */
    case 4u: /* QFR_FILENAME */
    case 5u: /* QFR_FONTFULLPATH */
        return emit_bytes(name.c_str(), (DWORD)(name.size() + 1u));
    case 2u: { /* QFR_LOGFONT (LOGFONTA) */
        LOGFONTA_GDI_ lf = {};
        lf.lfHeight = -16;
        lf.lfWeight = 400;
        lf.lfCharSet = 1; /* DEFAULT_CHARSET */
        size_t copy_n = std::min<size_t>(name.size(), 31u);
        memcpy(lf.lfFaceName, name.data(), copy_n);
        lf.lfFaceName[copy_n] = '\0';
        return emit_bytes(&lf, sizeof lf);
    }
    case 3u: { /* QFR_ISTRUETYPE */
        BOOL is_tt = TRUE;
        return emit_bytes(&is_tt, sizeof is_tt);
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}

/* _GetGlyphOutlineWow@28 */
static WINAPI DWORD tt_GetGlyphOutlineWow(HDC hdc, UINT uChar, UINT fuFormat,
                                          void *lpgm, DWORD cjBuffer, void *pvBuffer, const void *lpmat2)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return GDI_ERR_;
    }
    if (!lpgm) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return GDI_ERR_;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(lpgm, sizeof(GLYPHMETRICS_GDI_), &st)) {
        tt_set_last_error(probe_err(st));
        return GDI_ERR_;
    }
    MAT2_GDI_ mat_snap = {};
    const MAT2_GDI_ *mat_use = nullptr;
    if (lpmat2) {
        if (!tt_probe_read_val((const MAT2_GDI_ *)lpmat2, &mat_snap, &st)) {
            tt_set_last_error(probe_err(st));
            return GDI_ERR_;
        }
        mat_use = &mat_snap;
    }
    bool want_buf = ((fuFormat & 7u) != 0u) && pvBuffer && cjBuffer > 0;
    if (want_buf) {
        if (!tt_probe_write_range(pvBuffer, cjBuffer, &st)) {
            tt_set_last_error(probe_err(st));
            return GDI_ERR_;
        }
    }
    typedef DWORD (WINAPI *ggoa_t)(HDC, UINT, UINT, GLYPHMETRICS_GDI_ *, DWORD, void *, const MAT2_GDI_ *);
    static void *s_ggoa;
    auto pGgoa = cached_fn<ggoa_t>(&s_ggoa, "gdi32", "GetGlyphOutlineA");
    if (!pGgoa) return GDI_ERR_;
    GLYPHMETRICS_GDI_ gm = {};
    std::unique_ptr<uint8_t[]> tmp;
    if (want_buf) {
        tmp.reset(new (std::nothrow) uint8_t[cjBuffer]);
        if (!tmp) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return GDI_ERR_;
        }
    }
    DWORD r = pGgoa(hdc, uChar, fuFormat, &gm, want_buf ? cjBuffer : 0,
                    tmp.get(), mat_use);
    if (r == GDI_ERR_) return GDI_ERR_;
    memcpy(lpgm, &gm, sizeof gm);
    if (want_buf && r > 0 && r <= cjBuffer) {
        memcpy(pvBuffer, tmp.get(), r);
    }
    return r;
}

/* _GetHFONT@4 */
static WINAPI TT_NOSP HGDIOBJ tt_GetHFONT(HDC hdc)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    gdi_shared_guard_ms g;
    uint32_t v = (uint32_t)(uintptr_t)hdc, i = v & 0xFFFFu;
    if (!i) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    const gdi_slot &sl = gdi_slots[i];
    uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
    if ((meta >> 16) != (v >> 16) || !gdi_type_matches(G_DC, (int)(meta & 0xFFu))) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    gdi_obj *o = __atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (g.stripe >= 0 && (int)(meta & 0xFFu) == G_MEMDC) {
        gdi_obj_fast_lock(o);
        bool ok = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE) == meta &&
                  __atomic_load_n(&sl.obj, __ATOMIC_RELAXED) == o;
        HGDIOBJ font = ok ? static_cast<gdi_dc *>(o)->s.font : nullptr;
        gdi_obj_fast_unlock(o);
        if (!ok) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        return font;
    }
    return static_cast<gdi_dc *>(o)->s.font;
}

/* _GetProcessSessionFonts@20 */
static WINAPI DWORD tt_GetProcessSessionFonts(ULONG_PTR dwSessionOrProc, ULONG_PTR dwFlags,
                                              void *pBuffer, DWORD cbBuffer, DWORD *pcbNeeded)
{
    (void)dwSessionOrProc;
    (void)dwFlags;
    NTSTATUS st = ST_SUCCESS_;
    if (pcbNeeded && !tt_probe_write_range(pcbNeeded, sizeof(DWORD), &st)) {
        tt_set_last_error(probe_err(st));
        return 0;
    }
    if (pBuffer && cbBuffer > 0) {
        if (!tt_probe_write_range(pBuffer, cbBuffer, &st)) {
            tt_set_last_error(probe_err(st));
            return 0;
        }
    }
    std::vector<UNIVERSAL_FONT_ID_> ufis = collect_system_font_ufis();
    uint64_t need64 = (uint64_t)ufis.size() * (uint64_t)sizeof(UNIVERSAL_FONT_ID_);
    DWORD needed = (DWORD)std::min<uint64_t>(need64, UINT_MAX);
    if (pcbNeeded) *pcbNeeded = needed;
    if (!pBuffer || cbBuffer == 0) {
        return (DWORD)ufis.size();
    }
    size_t cap_cnt = cbBuffer / sizeof(UNIVERSAL_FONT_ID_);
    size_t copy_cnt = std::min<size_t>(cap_cnt, ufis.size());
    if (copy_cnt > 0) {
        memcpy(pBuffer, ufis.data(), copy_cnt * sizeof(UNIVERSAL_FONT_ID_));
    }
    if (cbBuffer < needed) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return (DWORD)copy_cnt;
    }
    return (DWORD)ufis.size();
}

/* _GetStringBitmapW@20 */
static WINAPI UINT tt_GetStringBitmapW(HDC hdc, LPCWSTR pwsz, BOOL bDoCall, UINT cjSize, BYTE *lpSB)
{
    if (!bDoCall) return 0;
    GuestStrBuf<WCHAR> w;
    if (!read_guest_str_buf(pwsz, w, false)) return 0;
    return get_string_bitmap_impl(hdc, w.c_str(), w.len, cjSize, lpSB);
}

/* _GetStringBitmapA@20 */
static WINAPI UINT tt_GetStringBitmapA(HDC hdc, LPCSTR psz, BOOL bDoCall, UINT cjSize, BYTE *lpSB)
{
    if (!bDoCall) return 0;
    GuestStrBuf<char> a;
    if (!read_guest_str_buf(psz, a, false)) return 0;
    GuestStrBuf<WCHAR> w;
    if (!acp_to_u16_buf(a.c_str(), a.len, w)) return 0;
    return get_string_bitmap_impl(hdc, w.c_str(), w.len, cjSize, lpSB);
}

/* _GetTextExtentExPointWPri@28 */
static WINAPI BOOL tt_GetTextExtentExPointWPri(HDC hdc, LPCWSTR lpwsz, int cwc, int dxMax,
                                               int *pcCh, int *pdxOut, SIZE *psize)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!psize || cwc < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(psize, sizeof(SIZE), &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    if (pcCh && !tt_probe_write_range(pcCh, sizeof(int), &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    std::unique_ptr<WCHAR[]> chars;
    if (cwc > 0) {
        if (!lpwsz) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t in_bytes = 0;
        if (!tt::checked_mul((size_t)cwc, sizeof(WCHAR), &in_bytes)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_probe_read_range(lpwsz, in_bytes, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        chars.reset(new (std::nothrow) WCHAR[(size_t)cwc]);
        if (!chars) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(chars.get(), lpwsz, in_bytes)) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
    }
    std::unique_ptr<int[]> dx;
    size_t dx_bytes = 0;
    if (pdxOut && cwc > 0) {
        if (!tt::checked_mul((size_t)cwc, sizeof(int), &dx_bytes)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_probe_write_range(pdxOut, dx_bytes, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        dx.reset(new (std::nothrow) int[(size_t)cwc]());
        if (!dx) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    typedef BOOL (WINAPI *gteepw_t)(HDC, LPCWSTR, int, int, int *, int *, SIZE *);
    static void *s_gteepw;
    auto pGteepw = cached_fn<gteepw_t>(&s_gteepw, "gdi32", "GetTextExtentExPointW");
    if (!pGteepw) return FALSE;
    int fit = 0;
    SIZE sz = {};
    if (!pGteepw(hdc, chars ? chars.get() : (LPCWSTR)u"", cwc, dxMax,
                 pcCh ? &fit : nullptr, dx.get(), &sz)) {
        return FALSE;
    }
    *psize = sz;
    if (pcCh) *pcCh = fit;
    if (pdxOut && dx && !tt_poke_copy(pdxOut, dx.get(), dx_bytes)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}

/* _GetTextFaceAliasW@12 */
static WINAPI int tt_GetTextFaceAliasW(HDC hdc, int cChar, LPWSTR pszOut)
{
    WCHAR alias[64] = {};
    size_t alias_len = 0;
    {
        gdi_shared_guard_ms g;
        uint32_t v = (uint32_t)(uintptr_t)hdc, i = v & 0xFFFFu;
        const gdi_slot *sl = i ? &gdi_slots[i] : nullptr;
        uint32_t meta = sl ? __atomic_load_n(&sl->fast_meta, __ATOMIC_ACQUIRE) : 0u;
        int ty = (int)(meta & 0xFFu);
        gdi_obj *o = (sl && (meta >> 16) == (v >> 16) && gdi_type_matches(G_DC, ty))
            ? __atomic_load_n(&sl->obj, __ATOMIC_ACQUIRE) : nullptr;
        if (!o) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        HGDIOBJ hfont = nullptr;
        if (g.stripe >= 0 && ty == G_MEMDC) {
            gdi_obj_fast_lock(o);
            bool ok = __atomic_load_n(&sl->fast_meta, __ATOMIC_ACQUIRE) == meta &&
                      __atomic_load_n(&sl->obj, __ATOMIC_RELAXED) == o;
            if (ok) hfont = static_cast<gdi_dc *>(o)->s.font;
            gdi_obj_fast_unlock(o);
            if (!ok) {
                tt_set_last_error(ERROR_INVALID_HANDLE);
                return 0;
            }
        } else {
            hfont = static_cast<gdi_dc *>(o)->s.font;
        }
        gdi_font *font = static_cast<gdi_font *>(g ? gdi_get_shared(hfont, G_FONT) : gdi_get_locked_raw(hfont, G_FONT));
        if (font && font->lf.lfFaceName[0]) {
            while (alias_len < 32 && font->lf.lfFaceName[alias_len]) {
                alias[alias_len] = font->lf.lfFaceName[alias_len];
                alias_len++;
            }
        }
    }
    if (alias_len == 0) {
        typedef int (WINAPI *gtfw_t)(HDC, int, LPWSTR);
        static void *s_gtfw;
        auto pGtfw = cached_fn<gtfw_t>(&s_gtfw, "gdi32", "GetTextFaceW");
        if (pGtfw && pGtfw(hdc, 64, alias) > 0) {
            while (alias_len < 64 && alias[alias_len]) alias_len++;
        }
    }
    if (!pszOut) {
        return (int)alias_len + 1;
    }
    if (cChar <= 0 || (size_t)cChar > SIZE_MAX / sizeof(WCHAR)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(pszOut, (size_t)cChar * sizeof(WCHAR), &st)) {
        tt_set_last_error(probe_err(st));
        return 0;
    }
    size_t copy_n = std::min<size_t>((size_t)(cChar - 1), alias_len);
    if (copy_n > 0) memcpy(pszOut, alias, copy_n * sizeof(WCHAR));
    pszOut[copy_n] = 0;
    return (int)copy_n + 1;
}

/* _SetFontEnumeration@4 */
static WINAPI ULONG tt_SetFontEnumeration(ULONG ulType)
{
    return __atomic_exchange_n(&g_font_enum_type, ulType, __ATOMIC_ACQ_REL);
}

/* _UnloadNetworkFonts@4 */
static WINAPI BOOL tt_UnloadNetworkFonts(ULONG ulFlags)
{
    (void)ulFlags;
    struct net_font_item {
        std::u16string path;
        int flags;
        uint32_t ref_count;
    };
    std::vector<net_font_item> to_remove;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        size_t unc_count = 0;
        for (const auto &kv : g_font_tracking) {
            if (is_unc_path_u16(kv.second.orig_path)) unc_count++;
        }
        if (unc_count && !tt::try_vec_grow(to_remove, unc_count)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (auto it = g_font_tracking.begin(); it != g_font_tracking.end(); ) {
            if (is_unc_path_u16(it->second.orig_path)) {
                to_remove.push_back({ std::move(it->second.orig_path), it->second.flags, it->second.ref_count });
                it = g_font_tracking.erase(it);
            } else {
                ++it;
            }
        }
    }
    typedef BOOL (WINAPI *rfrew_t)(LPCWSTR, DWORD, void *);
    static void *s_rfrew;
    auto pRfrew = cached_fn<rfrew_t>(&s_rfrew, "gdi32", "RemoveFontResourceExW");
    for (const auto &item : to_remove) {
        uint32_t n = item.ref_count ? item.ref_count : 1u;
        for (uint32_t i = 0; i < n; i++) {
            if (pRfrew) pRfrew((LPCWSTR)item.path.c_str(), (DWORD)item.flags, nullptr);
        }
    }
    if (!to_remove.empty()) {
        __atomic_add_fetch(&g_font_query_ts, 1, __ATOMIC_ACQ_REL);
    }
    return TRUE;
}

/* ============================================================================
 * Group B: EMF Spooling, Forms, Printer, Script, GLS & DeviceCapabilitiesEx (25)
 * ============================================================================ */

/* _DeviceCapabilitiesExW@24 */
static WINAPI int tt_DeviceCapabilitiesExW(LPCWSTR lpDriverName, LPCWSTR lpDeviceName, LPCWSTR lpPort,
                                           WORD iIndex, LPWSTR lpOutput, const void *lpDevMode)
{
    std::u16string drv, dev, port;
    if (!read_guest_wstr(lpDriverName, drv, true)) return -1;
    if (!read_guest_wstr(lpDeviceName, dev, false)) return -1;
    if (!read_guest_wstr(lpPort, port, true)) return -1;
    std::vector<uint8_t> dm;
    if (!probe_and_snapshot_devmode(lpDevMode, true, dm)) return -1;
    return device_caps_ex_impl(dev, iIndex, lpOutput, dm, true);
}

/* _DeviceCapabilitiesExA@24 */
static WINAPI int tt_DeviceCapabilitiesExA(LPCSTR lpDriverName, LPCSTR lpDeviceName, LPCSTR lpPort,
                                           WORD iIndex, LPSTR lpOutput, const void *lpDevMode)
{
    std::string drv, dev, port;
    if (!read_guest_cstr(lpDriverName, drv, true)) return -1;
    if (!read_guest_cstr(lpDeviceName, dev, false)) return -1;
    if (!read_guest_cstr(lpPort, port, true)) return -1;
    std::vector<uint8_t> dm;
    if (!probe_and_snapshot_devmode(lpDevMode, false, dm)) return -1;
    std::u16string dev_w = acp_to_u16(dev);
    return device_caps_ex_impl(dev_w, iIndex, lpOutput, dm, false);
}

/* _DeviceCapabilitiesEx@24 */
static WINAPI int tt_DeviceCapabilitiesEx(LPCSTR lpDriverName, LPCSTR lpDeviceName, LPCSTR lpPort,
                                          WORD iIndex, LPSTR lpOutput, const void *lpDevMode)
{
    return tt_DeviceCapabilitiesExA(lpDriverName, lpDeviceName, lpPort, iIndex, lpOutput, lpDevMode);
}

/* _StartFormPage@4 */
static WINAPI int tt_StartFormPage(HDC hdc)
{
    int kind = -1;
    const gdi_obj *id = dc_identity(hdc, &kind);
    if (!id) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return SP_ERROR_;
    }
    prune_stale_dc_maps();
    bool started_printer_page = false;
    if (kind == 6 /* printer */) {
        typedef int (WINAPI *sp_t)(HDC);
        static void *s_sp;
        auto pSp = cached_fn<sp_t>(&s_sp, "gdi32", "StartPage");
        if (pSp && pSp(hdc) > 0) started_printer_page = true;
    }
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_form_pages.find(hdc);
        if (it == g_form_pages.end()) {
            if (!tt::try_hash_insert_probe(g_form_pages)) {
                tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */);
                return SP_ERROR_;
            }
            it = g_form_pages.emplace(hdc, form_page_state{}).first;
        }
        auto &st = it->second;
        __atomic_store_n(&g_font_emf_has_dc, 1u, __ATOMIC_RELEASE);
        if (st.obj != id) {
            st = {};
            st.obj = id;
        }
        st.in_form_page = true;
        st.started_printer_page = started_printer_page;
        st.page_count++;
    }
    return 1;
}

/* _EndFormPage@4 */
static WINAPI int tt_EndFormPage(HDC hdc)
{
    int kind = -1;
    const gdi_obj *id = dc_identity(hdc, &kind);
    if (!id) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return SP_ERROR_;
    }
    bool was_in_page = false;
    bool end_printer = false;
    {
        tt::ScopedLock l(g_font_emf_lock);
        auto it = g_form_pages.find(hdc);
        if (it != g_form_pages.end() && it->second.obj == id && it->second.in_form_page) {
            was_in_page = true;
            end_printer = it->second.started_printer_page;
            it->second.in_form_page = false;
            it->second.started_printer_page = false;
        }
    }
    if (!was_in_page) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return SP_ERROR_;
    }
    if (end_printer && kind == 6) {
        typedef int (WINAPI *ep_t)(HDC);
        static void *s_ep;
        auto pEp = cached_fn<ep_t>(&s_ep, "gdi32", "EndPage");
        if (pEp && pEp(hdc) <= 0) return SP_ERROR_;
    }
    return 1;
}

/* _GdiAddGlsBounds@8 */
static WINAPI BOOL tt_GdiAddGlsBounds(HDC hdc, const RECT *prc)
{
    const gdi_obj *id = dc_identity(hdc);
    if (!id) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!prc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RECT rc = {};
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_read_val(prc, &rc, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    prune_stale_dc_maps();
    /* Update DC bounding rectangle when bounds tracking is enabled. */
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (dc && static_cast<const gdi_obj *>(dc) == id && dc->track_bounds) {
            if (dc->bounds.right <= dc->bounds.left || dc->bounds.bottom <= dc->bounds.top) {
                dc->bounds = rc;
            } else {
                dc->bounds.left   = std::min(dc->bounds.left, rc.left);
                dc->bounds.top    = std::min(dc->bounds.top, rc.top);
                dc->bounds.right  = std::max(dc->bounds.right, rc.right);
                dc->bounds.bottom = std::max(dc->bounds.bottom, rc.bottom);
            }
        }
    }
    bool oom = false;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_gls_state.find(hdc);
        if (it == g_gls_state.end()) {
            if (!tt::try_hash_insert_probe(g_gls_state)) oom = true;
            else it = g_gls_state.emplace(hdc, gls_dc_state{}).first;
        }
        if (!oom) {
            auto &gs = it->second;
            __atomic_store_n(&g_font_emf_has_dc, 1u, __ATOMIC_RELEASE);
            if (gs.obj != id) {
                gs = {};
                gs.obj = id;
            }
            if (!gs.has_bounds) {
                gs.bounds = rc;
                gs.has_bounds = true;
            } else {
                gs.bounds.left   = std::min(gs.bounds.left, rc.left);
                gs.bounds.top    = std::min(gs.bounds.top, rc.top);
                gs.bounds.right  = std::max(gs.bounds.right, rc.right);
                gs.bounds.bottom = std::max(gs.bounds.bottom, rc.bottom);
            }
        }
    }
    if (oom) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}

/* _GdiAddGlsRecord@16 */
static WINAPI BOOL tt_GdiAddGlsRecord(HDC hdc, DWORD cb, const BYTE *pb, const RECT *prc)
{
    int type = 0;
    const gdi_obj *id = dc_identity(hdc, nullptr, &type);
    if (!id) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    tt::TryBuf data;
    if (cb > 0) {
        if (!pb) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read_range(pb, cb, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        uint8_t buf[2048];
        size_t off = 0;
        while (off < cb) {
            size_t k = std::min<size_t>(sizeof(buf), (size_t)cb - off);
            if (!tt_peek_copy(buf, pb + off, k)) {
                tt_set_last_error(ERR_NOACCESS_);
                return FALSE;
            }
            if (!data.append(buf, k)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            off += k;
        }
    }
    bool has_rc = false;
    RECT rc = {};
    if (prc) {
        if (!tt_probe_read_val(prc, &rc, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        has_rc = true;
    }
    prune_stale_dc_maps();
    if (has_rc) {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (dc && static_cast<const gdi_obj *>(dc) == id && dc->track_bounds) {
            if (dc->bounds.right <= dc->bounds.left || dc->bounds.bottom <= dc->bounds.top) {
                dc->bounds = rc;
            } else {
                dc->bounds.left   = std::min(dc->bounds.left, rc.left);
                dc->bounds.top    = std::min(dc->bounds.top, rc.top);
                dc->bounds.right  = std::max(dc->bounds.right, rc.right);
                dc->bounds.bottom = std::max(dc->bounds.bottom, rc.bottom);
            }
        }
    }
    bool oom = false;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_gls_state.find(hdc);
        bool inserted = false;
        if (it == g_gls_state.end()) {
            if (!tt::try_hash_insert_probe(g_gls_state)) oom = true;
            else {
                it = g_gls_state.emplace(hdc, gls_dc_state{}).first;
                inserted = true;
            }
        }
        if (!oom) {
            auto &gs = it->second;
            bool reset_gs = (gs.obj != id);
            size_t need = reset_gs ? 1u : gs.records.size() + 1u;
            if (!tt::try_vec_grow(gs.records, need)) {
                if (inserted) g_gls_state.erase(it);
                oom = true;
            } else {
                __atomic_store_n(&g_font_emf_has_dc, 1u, __ATOMIC_RELEASE);
                if (reset_gs) {
                    gs.records.clear();
                    gs.has_bounds = false;
                    gs.bounds = {};
                    gs.obj = id;
                }
                if (has_rc) {
                    if (!gs.has_bounds) {
                        gs.bounds = rc;
                        gs.has_bounds = true;
                    } else {
                        gs.bounds.left   = std::min(gs.bounds.left, rc.left);
                        gs.bounds.top    = std::min(gs.bounds.top, rc.top);
                        gs.bounds.right  = std::max(gs.bounds.right, rc.right);
                        gs.bounds.bottom = std::max(gs.bounds.bottom, rc.bottom);
                    }
                }
                gls_record_item item;
                item.data = std::move(data);
                item.has_rect = has_rc;
                item.rc = rc;
                gs.records.push_back(std::move(item));
            }
        }
    }
    if (oom) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}

/* _GdiArtificialDecrementDriver@8 */
static WINAPI BOOL tt_GdiArtificialDecrementDriver(LPCWSTR pwszDriverName, BOOL bWait)
{
    (void)bWait;
    std::u16string drv;
    if (!read_guest_wstr(pwszDriverName, drv, false) || drv.empty()) {
        if (pwszDriverName && drv.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string key = lower_u16(drv);
    tt::SysvScopedLock l(g_font_emf_lock);
    auto it = g_driver_refs.find(key);
    if (it != g_driver_refs.end()) {
        if (it->second > 1) it->second--;
        else g_driver_refs.erase(it);
    }
    return TRUE;
}

/* _GdiStartDocEMF@8 */
static WINAPI BOOL tt_GdiStartDocEMF(HANDLE SpoolFileHandle, const void *pDocInfo)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    std::u16string doc_name, out_path, datatype;
    if (pDocInfo) {
        DOCINFOW_GDI_ di = {};
        NTSTATUS st = ST_SUCCESS_;
        if (!tt_probe_read_val((const DOCINFOW_GDI_ *)pDocInfo, &di, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        if (di.cbSize < (int)sizeof(DOCINFOW_GDI_)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!read_guest_wstr(di.lpszDocName, doc_name, true)) return FALSE;
        if (!read_guest_wstr(di.lpszOutput, out_path, true)) return FALSE;
        if (!read_guest_wstr(di.lpszDatatype, datatype, true)) return FALSE;
    }
    prune_stale_spool_docs();
    std::vector<HGDIOBJ> old_pages;
    HDC old_active_dc = nullptr;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it == g_emf_spools.end()) {
            if (!tt::try_hash_insert_probe(g_emf_spools)) {
                tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */);
                return FALSE;
            }
            it = g_emf_spools.emplace(SpoolFileHandle, emf_spool_doc{}).first;
        }
        auto &doc = it->second;
        if (doc.active_rec_dc) {
            old_active_dc = doc.active_rec_dc;
            doc.active_rec_dc = nullptr;
        }
        old_pages.swap(doc.pages);
        doc.gen = ++g_emf_spool_gen;
        doc.doc_started = true;
        doc.in_page = false;
        doc.doc_name = std::move(doc_name);
        doc.output_path = std::move(out_path);
        doc.datatype = std::move(datatype);
    }
    std::vector<HDC> old_dcs;
    if (old_active_dc && tt::try_vec_grow(old_dcs, 1u)) old_dcs.push_back(old_active_dc);
    destroy_emf_handles(old_pages, old_dcs);
    return TRUE;
}

/* _GdiStartPageEMF@4 */
static WINAPI BOOL tt_GdiStartPageEMF(HANDLE SpoolFileHandle)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    {
        tt::ScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it == g_emf_spools.end() || !it->second.doc_started) {
            tt_set_last_error(ERR_INVALID_STATE_);
            return FALSE;
        }
        if (it->second.in_page) return TRUE;
    }
    /* Ensure the spool file's playback DC is initialized outside the lock. */
    typedef HDC (WINAPI *ggdc_t)(HANDLE);
    static void *s_ggdc;
    auto pGgdc = cached_fn<ggdc_t>(&s_ggdc, "gdi32", "GdiGetDC");
    if (pGgdc) pGgdc(SpoolFileHandle);

    {
        tt::ScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it == g_emf_spools.end() || !it->second.doc_started) {
            tt_set_last_error(ERR_INVALID_STATE_);
            return FALSE;
        }
        it->second.in_page = true;
    }
    return TRUE;
}

/* _GdiEndPageEMF@8 */
static WINAPI BOOL tt_GdiEndPageEMF(HANDLE SpoolFileHandle, DWORD dwOptimization)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool active = false;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it != g_emf_spools.end() && it->second.doc_started && it->second.in_page) {
            active = true;
        }
    }
    if (!active) {
        tt_set_last_error(ERR_INVALID_STATE_);
        return FALSE;
    }
    /* Materialize a real HENHMETAFILE for the completed page outside the lock. */
    HGDIOBJ page_emf = create_empty_emf_page();
    bool committed = false, oom = false;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it != g_emf_spools.end() && it->second.doc_started && it->second.in_page) {
            if (page_emf && !tt::try_vec_grow(it->second.pages, it->second.pages.size() + 1)) {
                oom = true;
            } else {
                it->second.in_page = false;
                it->second.last_optimization = dwOptimization;
                if (page_emf) {
                    it->second.pages.push_back(page_emf);
                    page_emf = nullptr;
                }
                committed = true;
            }
        }
    }
    if (page_emf) {
        typedef BOOL (WINAPI *demf_t)(HGDIOBJ);
        static void *s_demf;
        if (auto pDemf = cached_fn<demf_t>(&s_demf, "gdi32", "DeleteEnhMetaFile")) pDemf(page_emf);
    }
    if (oom) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!committed) {
        tt_set_last_error(ERR_INVALID_STATE_);
        return FALSE;
    }
    return TRUE;
}

/* _GdiEndDocEMF@4 */
static WINAPI BOOL tt_GdiEndDocEMF(HANDLE SpoolFileHandle)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool need_end_page = false;
    bool doc_started = false;
    {
        tt::ScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it != g_emf_spools.end() && it->second.doc_started) {
            doc_started = true;
            need_end_page = it->second.in_page;
        }
    }
    if (!doc_started) {
        tt_set_last_error(ERR_INVALID_STATE_);
        return FALSE;
    }
    if (need_end_page) {
        if (!tt_GdiEndPageEMF(SpoolFileHandle, 0)) return FALSE;
    }
    {
        tt::ScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it != g_emf_spools.end()) {
            it->second.doc_started = false;
            it->second.in_page = false;
        }
    }
    return TRUE;
}

/* _GdiGetPageCount@4 */
static WINAPI DWORD tt_GdiGetPageCount(HANDLE SpoolFileHandle)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    tt::ScopedLock l(g_font_emf_lock);
    auto it = g_emf_spools.find(SpoolFileHandle);
    if (it == g_emf_spools.end()) return 0;
    return (DWORD)it->second.pages.size();
}

/* _GdiGetPageHandle@12 */
static WINAPI HANDLE tt_GdiGetPageHandle(HANDLE SpoolFileHandle, DWORD Page, DWORD *pdwPageType)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    NTSTATUS st = ST_SUCCESS_;
    if (pdwPageType && !tt_probe_write_range(pdwPageType, sizeof(DWORD), &st)) {
        tt_set_last_error(probe_err(st));
        return nullptr;
    }
    if (Page == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    HGDIOBJ page_h = nullptr;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it != g_emf_spools.end() && Page <= it->second.pages.size()) {
            page_h = it->second.pages[Page - 1u];
        }
    }
    if (!page_h) {
        tt_set_last_error(ERR_NO_MORE_ITEMS_);
        return nullptr;
    }
    if (pdwPageType) *pdwPageType = EMF_PP_NORMAL_;
    return (HANDLE)page_h;
}

/* _GdiPlayPageEMF@20 */
static WINAPI BOOL tt_GdiPlayPageEMF(HANDLE SpoolFileHandle, HANDLE hemf,
                                     const RECT *prectDocument, const RECT *prectBorder, const RECT *prectClip)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!prectDocument) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    RECT rc_doc = {}, rc_border = {}, rc_clip = {};
    if (!tt_probe_read_val(prectDocument, &rc_doc, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    if (prectBorder && !tt_probe_read_val(prectBorder, &rc_border, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    bool has_clip = false;
    if (prectClip) {
        if (!tt_probe_read_val(prectClip, &rc_clip, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        has_clip = true;
    }
    typedef DWORD (WINAPI *got_t)(HGDIOBJ);
    typedef HDC (WINAPI *ggdc_t)(HANDLE);
    typedef int (WINAPI *sdc_t)(HDC);
    typedef BOOL (WINAPI *rdc_t)(HDC, int);
    typedef int (WINAPI *icr_t)(HDC, int, int, int, int);
    typedef BOOL (WINAPI *pemf_t)(HDC, HGDIOBJ, const RECT *);
    static void *s_got, *s_ggdc, *s_sdc, *s_rdc, *s_icr, *s_pemf;
    auto pGot = cached_fn<got_t>(&s_got, "gdi32", "GetObjectType");
    if (!hemf || !pGot || pGot((HGDIOBJ)hemf) != G_ENHMETAFILE) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto pGgdc = cached_fn<ggdc_t>(&s_ggdc, "gdi32", "GdiGetDC");
    auto pSdc  = cached_fn<sdc_t>(&s_sdc, "gdi32", "SaveDC");
    auto pRdc  = cached_fn<rdc_t>(&s_rdc, "gdi32", "RestoreDC");
    auto pIcr  = cached_fn<icr_t>(&s_icr, "gdi32", "IntersectClipRect");
    auto pPemf = cached_fn<pemf_t>(&s_pemf, "gdi32", "PlayEnhMetaFile");
    HDC hdc = pGgdc ? pGgdc(SpoolFileHandle) : nullptr;
    if (!hdc || !pPemf) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    int saved = (has_clip && pSdc) ? pSdc(hdc) : 0;
    if (has_clip && pIcr) {
        pIcr(hdc, rc_clip.left, rc_clip.top, rc_clip.right, rc_clip.bottom);
    }
    BOOL ok = pPemf(hdc, (HGDIOBJ)hemf, &rc_doc);
    if (saved && pRdc) pRdc(hdc, saved);
    return ok;
}

/* _GdiPlayPrivatePageEMF@12 */
static WINAPI BOOL tt_GdiPlayPrivatePageEMF(HANDLE SpoolFileHandle, DWORD dwPage, const RECT *prectDocument)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!prectDocument || dwPage == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RECT rc_doc = {};
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_read_val(prectDocument, &rc_doc, &st)) {
        tt_set_last_error(probe_err(st));
        return FALSE;
    }
    HGDIOBJ hemf = nullptr;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it != g_emf_spools.end() && dwPage <= it->second.pages.size()) {
            hemf = it->second.pages[dwPage - 1u];
        }
    }
    if (!hemf) {
        tt_set_last_error(ERR_NO_MORE_ITEMS_);
        return FALSE;
    }
    typedef HDC (WINAPI *ggdc_t)(HANDLE);
    typedef BOOL (WINAPI *pemf_t)(HDC, HGDIOBJ, const RECT *);
    static void *s_ggdc, *s_pemf;
    auto pGgdc = cached_fn<ggdc_t>(&s_ggdc, "gdi32", "GdiGetDC");
    auto pPemf = cached_fn<pemf_t>(&s_pemf, "gdi32", "PlayEnhMetaFile");
    HDC hdc = pGgdc ? pGgdc(SpoolFileHandle) : nullptr;
    if (!hdc || !pPemf) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return pPemf(hdc, hemf, &rc_doc);
}

/* _GdiResetDCEMF@8 */
static WINAPI BOOL tt_GdiResetDCEMF(HANDLE SpoolFileHandle, const void *pCurrDM)
{
    if (!is_valid_spool_handle(SpoolFileHandle)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    std::vector<uint8_t> dm;
    if (!probe_and_snapshot_devmode(pCurrDM, true, dm)) return FALSE;
    {
        tt::SysvScopedLock l(g_font_emf_lock);
        auto it = g_emf_spools.find(SpoolFileHandle);
        if (it == g_emf_spools.end()) {
            if (!tt::try_hash_insert_probe(g_emf_spools)) {
                tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */);
                return FALSE;
            }
            it = g_emf_spools.emplace(SpoolFileHandle, emf_spool_doc{}).first;
        }
        auto &doc = it->second;
        if (doc.gen == 0) doc.gen = ++g_emf_spool_gen;
        if (!dm.empty()) doc.devmode_bytes = std::move(dm);
    }
    return TRUE;
}

/* _GdiPlayEMF@20 */
static WINAPI BOOL tt_GdiPlayEMF(LPWSTR pwszPrinterName, void *pDevmode, LPWSTR pwszDocName,
                                 void *pfnEMFPlayFn, HANDLE hPageQuery)
{
    typedef HANDLE (WINAPI *gsfh_t)(LPWSTR, void *, LPWSTR);
    typedef BOOL (WINAPI *dsfh_t)(HANDLE);
    typedef HDC (WINAPI *ggdc_t)(HANDLE);
    typedef BOOL (WINAPI *grdc_t)(HDC);
    static void *s_gsfh, *s_dsfh, *s_ggdc, *s_grdc;
    auto pGsfh = cached_fn<gsfh_t>(&s_gsfh, "gdi32", "GdiGetSpoolFileHandle");
    auto pDsfh = cached_fn<dsfh_t>(&s_dsfh, "gdi32", "GdiDeleteSpoolFileHandle");
    auto pGgdc = cached_fn<ggdc_t>(&s_ggdc, "gdi32", "GdiGetDC");
    auto pGrdc = cached_fn<grdc_t>(&s_grdc, "gdi32", "GdiReleaseDC");

    HANDLE hSpool = nullptr;
    {
        std::u16string printer, doc_name;
        if (!read_guest_wstr(pwszPrinterName, printer, false) || printer.empty()) {
            if (pwszPrinterName && printer.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!read_guest_wstr(pwszDocName, doc_name, true)) return FALSE;
        std::vector<uint8_t> dm;
        if (!probe_and_snapshot_devmode(pDevmode, true, dm)) return FALSE;
        if (pfnEMFPlayFn && !tt_code_callable(pfnEMFPlayFn)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (!pGsfh || !pDsfh || !pGgdc || !pGrdc) return FALSE;
        /* Pass validated guest pDevmode (or nullptr) so GdiGetSpoolFileHandle never probes a host pointer. */
        hSpool = pGsfh((LPWSTR)printer.c_str(), pDevmode, doc_name.empty() ? nullptr : (LPWSTR)doc_name.c_str());
    }
    if (!hSpool) return FALSE;
    tt::UnwindUndo spool_undo(hSpool, [](void *p) {
        typedef BOOL (WINAPI *dsfh_t)(HANDLE);
        static void *s_u;
        if (auto fn = cached_fn<dsfh_t>(&s_u, "gdi32", "GdiDeleteSpoolFileHandle")) fn((HANDLE)p);
    });
    HDC hdc = pGgdc(hSpool);
    tt::UnwindUndo dc_undo(hdc, [](void *p) {
        if (!p) return;
        typedef BOOL (WINAPI *grdc_t)(HDC);
        static void *s_u;
        if (auto fn = cached_fn<grdc_t>(&s_u, "gdi32", "GdiReleaseDC")) fn((HDC)p);
    });
    BOOL ok = (hdc != nullptr);
    if (ok && pfnEMFPlayFn) {
        typedef BOOL (WINAPI *emf_play_proc_t)(HDC, INT, HANDLE);
        { tt::AppCall app; ok = ((emf_play_proc_t)pfnEMFPlayFn)(hdc, 1, hPageQuery); }
    }
    dc_undo.end();
    if (hdc) pGrdc(hdc);
    spool_undo.end();
    pDsfh(hSpool);
    prune_stale_spool_docs();
    return ok;
}

/* _GdiPlayJournal@20 */
static WINAPI BOOL tt_GdiPlayJournal(HDC hdc, LPCWSTR pwszFile, DWORD dwFlags, DWORD dwStartPage, DWORD dwEndPage)
{
    (void)dwFlags; (void)dwStartPage; (void)dwEndPage;
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    std::u16string path;
    if (!read_guest_wstr(pwszFile, path, false) || path.empty()) {
        if (pwszFile && path.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef HGDIOBJ (WINAPI *gemfw_t)(LPCWSTR);
    typedef UINT (WINAPI *gemfh_t)(HGDIOBJ, UINT, void *);
    typedef BOOL (WINAPI *pemf_t)(HDC, HGDIOBJ, const RECT *);
    typedef BOOL (WINAPI *demf_t)(HGDIOBJ);
    static void *s_gemfw, *s_gemfh, *s_pemf, *s_demf;
    auto pGemfw = cached_fn<gemfw_t>(&s_gemfw, "gdi32", "GetEnhMetaFileW");
    auto pGemfh = cached_fn<gemfh_t>(&s_gemfh, "gdi32", "GetEnhMetaFileHeader");
    auto pPemf  = cached_fn<pemf_t>(&s_pemf, "gdi32", "PlayEnhMetaFile");
    auto pDemf  = cached_fn<demf_t>(&s_demf, "gdi32", "DeleteEnhMetaFile");
    if (!pGemfw || !pPemf || !pDemf) return FALSE;
    tt_set_last_error(0);
    HGDIOBJ hemf = pGemfw((LPCWSTR)path.c_str());
    if (!hemf) {
        if (tt_get_last_error() == 0) tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    RECT rc = { 0, 0, 100, 100 };
    ENHMETAHEADER_MIN_ emh = {};
    if (pGemfh && pGemfh(hemf, sizeof emh, &emh) >= sizeof emh &&
        emh.rclBounds.right > emh.rclBounds.left && emh.rclBounds.bottom > emh.rclBounds.top) {
        rc = emh.rclBounds;
    }
    BOOL ok = pPemf(hdc, hemf, &rc);
    pDemf(hemf);
    return ok;
}

/* _GdiPlayDCScript@24 */
static WINAPI BOOL tt_GdiPlayDCScript(HDC hdc, const void *pScript, DWORD cjScript,
                                      void *pOut, DWORD cjOut, DWORD dwFlags)
{
    (void)dwFlags;
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    std::unique_ptr<uint8_t[]> script;
    if (cjScript > 0) {
        if (!pScript) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read_range(pScript, cjScript, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        script.reset(new (std::nothrow) uint8_t[cjScript]);
        if (!script) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(script.get(), pScript, cjScript)) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
    }
    if (cjOut > 0) {
        if (!pOut) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_write_range(pOut, cjOut, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        memset(pOut, 0, cjOut);
    }
    return play_emf_bytes_on_dc(hdc, script.get(), cjScript);
}

/* _GdiPlayScript@28 */
static WINAPI BOOL tt_GdiPlayScript(HDC hdc, const void *pScript, DWORD cjScript,
                                    void *pOut, DWORD cjOut, const void *pAux, DWORD cjAux)
{
    if (!dc_identity(hdc)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    NTSTATUS st = ST_SUCCESS_;
    std::unique_ptr<uint8_t[]> script;
    if (cjScript > 0) {
        if (!pScript) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read_range(pScript, cjScript, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
        script.reset(new (std::nothrow) uint8_t[cjScript]);
        if (!script) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(script.get(), pScript, cjScript)) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
    }
    if (cjOut > 0) {
        if (!pOut) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_write_range(pOut, cjOut, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
    }
    if (cjAux > 0) {
        if (!pAux) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read_range(pAux, cjAux, &st)) {
            tt_set_last_error(probe_err(st));
            return FALSE;
        }
    }
    if (cjOut > 0) {
        memset(pOut, 0, cjOut);
    }
    return play_emf_bytes_on_dc(hdc, script.get(), cjScript);
}

/* _GdiPrinterThunk@16 */
static WINAPI ULONG_PTR tt_GdiPrinterThunk(void *pvIn, void *pvOut, ULONG cjOut, ULONG ulReserved)
{
    (void)ulReserved;
    if (!pvIn) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (ULONG_PTR)GDI_ERR_;
    }
    struct UMTHDR_ {
        ULONG cjSize;
        ULONG ulID;
    };
    UMTHDR_ hdr = {};
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_read_val((const UMTHDR_ *)pvIn, &hdr, &st)) {
        tt_set_last_error(probe_err(st));
        return (ULONG_PTR)GDI_ERR_;
    }
    if (hdr.cjSize < sizeof(UMTHDR_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (ULONG_PTR)GDI_ERR_;
    }
    if (!tt_probe_read_range(pvIn, hdr.cjSize, &st)) {
        tt_set_last_error(probe_err(st));
        return (ULONG_PTR)GDI_ERR_;
    }
    if (cjOut > 0) {
        if (!pvOut) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return (ULONG_PTR)GDI_ERR_;
        }
        if (!tt_probe_write_range(pvOut, cjOut, &st)) {
            tt_set_last_error(probe_err(st));
            return (ULONG_PTR)GDI_ERR_;
        }
        memset(pvOut, 0, cjOut);
    }
    /* Query/ping UMPD thunk ID 0 returns success; unknown printer-driver thunks fail cleanly. */
    if (hdr.ulID == 0u) return 0u;
    tt_set_last_error(ERR_NOT_SUPPORTED_);
    return (ULONG_PTR)GDI_ERR_;
}

/* _IsValidEnhMetaRecord@8 */
static WINAPI BOOL tt_IsValidEnhMetaRecord(const void *pht, const void *pmr)
{
    return validate_emr_snapshot(pht, pmr, nullptr, nullptr) ? TRUE : FALSE;
}

/* _IsValidEnhMetaRecordOffExt@16 */
static WINAPI BOOL tt_IsValidEnhMetaRecordOffExt(const void *pht, const void *pmr, DWORD dwOffset, DWORD dwExt)
{
    DWORD nSize = 0;
    if (!validate_emr_snapshot(pht, pmr, nullptr, &nSize)) return FALSE;
    uint64_t end = (uint64_t)dwOffset + (uint64_t)dwExt;
    return (end <= (uint64_t)nSize) ? TRUE : FALSE;
}

/* _gdiPlaySpoolStream@24 (exact lowercase 'g' export name!) */
static WINAPI DWORD tt_gdiPlaySpoolStream(LPCSTR pPrinter, LPCSTR pOutput, LPCSTR pSpoolFile,
                                          DWORD dwPage, DWORD dwFlags, HANDLE hPrinter)
{
    (void)dwPage; (void)dwFlags; (void)hPrinter;
    GuestStrBuf<char> printer, output, spool_file;
    if (!read_guest_str_buf(pPrinter, printer, true)) return 0;
    if (!read_guest_str_buf(pOutput, output, true)) return 0;
    if (!read_guest_str_buf(pSpoolFile, spool_file, false) || spool_file.empty()) {
        if (pSpoolFile && spool_file.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    GuestStrBuf<WCHAR> wpath;
    if (!acp_to_u16_buf(spool_file.c_str(), spool_file.len, wpath)) return 0;
    typedef HGDIOBJ (WINAPI *gemfw_t)(LPCWSTR);
    typedef UINT (WINAPI *gemfh_t)(HGDIOBJ, UINT, void *);
    typedef HDC (WINAPI *ccd_t)(HDC);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    typedef BOOL (WINAPI *pemf_t)(HDC, HGDIOBJ, const RECT *);
    typedef BOOL (WINAPI *demf_t)(HGDIOBJ);
    static void *s_gemfw, *s_gemfh, *s_ccd, *s_ddc, *s_pemf, *s_demf;
    auto pGemfw = cached_fn<gemfw_t>(&s_gemfw, "gdi32", "GetEnhMetaFileW");
    auto pGemfh = cached_fn<gemfh_t>(&s_gemfh, "gdi32", "GetEnhMetaFileHeader");
    auto pCcd   = cached_fn<ccd_t>(&s_ccd, "gdi32", "CreateCompatibleDC");
    auto pDdc   = cached_fn<ddc_t>(&s_ddc, "gdi32", "DeleteDC");
    auto pPemf  = cached_fn<pemf_t>(&s_pemf, "gdi32", "PlayEnhMetaFile");
    auto pDemf  = cached_fn<demf_t>(&s_demf, "gdi32", "DeleteEnhMetaFile");
    if (!pGemfw || !pCcd || !pDdc || !pPemf || !pDemf) return 0;
    tt_set_last_error(0);
    HGDIOBJ hemf = pGemfw((LPCWSTR)wpath.c_str());
    if (!hemf) {
        if (tt_get_last_error() == 0) tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    HDC hdc = pCcd(nullptr);
    if (!hdc) {
        pDemf(hemf);
        return 0;
    }
    RECT rc = { 0, 0, 100, 100 };
    ENHMETAHEADER_MIN_ emh = {};
    if (pGemfh && pGemfh(hemf, sizeof emh, &emh) >= sizeof emh &&
        emh.rclBounds.right > emh.rclBounds.left && emh.rclBounds.bottom > emh.rclBounds.top) {
        rc = emh.rclBounds;
    }
    BOOL ok = pPemf(hdc, hemf, &rc);
    pDdc(hdc);
    pDemf(hemf);
    return ok ? 1u : 0u;
}

/* ---- LPK / Complex-Script Text, WordBreak & Font Path Helpers (14 exports) ---- */
namespace {
template <class F> inline F gdi_fn(void **slot, const char *dll, const char *name)
{ return (F)tt_cached_builtin(slot, dll, name); }
pthread_mutex_t g_lpk_ec_lock = PTHREAD_MUTEX_INITIALIZER;
constexpr size_t LPK_EC_TABLE_BYTES = 16u * sizeof(void *);
#ifdef __x86_64__
void *g_lpk_edit_control_export[16] = {};
void *g_lpk_edit_control_table = nullptr;
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
void *g_lpk_edit_control_table = nullptr;
#endif
DWORD g_lpk_edit_control_size = (DWORD)LPK_EC_TABLE_BYTES;
DWORD g_lpk_init_flags = 0;

static void *lpk_edit_control_table_get(void)
{
    void *cur = __atomic_load_n(&g_lpk_edit_control_table, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    tt::ScopedLock l(g_lpk_ec_lock);
    cur = g_lpk_edit_control_table;
    if (cur) return cur;
#ifdef __x86_64__
    void *buf = tt_heap_alloc(LPK_EC_TABLE_BYTES, true);
    if (!buf) return nullptr;
    memcpy(buf, g_lpk_edit_control_export, LPK_EC_TABLE_BYTES);
#else
    void *buf = tt_low_data_alloc(LPK_EC_TABLE_BYTES, alignof(void *));
    if (!buf) return nullptr;
    memset(buf, 0, LPK_EC_TABLE_BYTES);
#endif
    __atomic_store_n(&g_lpk_edit_control_table, buf, __ATOMIC_RELEASE);
    return buf;
}
} // namespace

static WINAPI BOOL tt_LpkInitialize(DWORD flags)
{
    __atomic_store_n(&g_lpk_init_flags, flags, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_LpkExtTextOut(HDC hdc, int x, int y, UINT fuOptions, const RECT *lprc,
                                    const WCHAR *lpString, UINT cbCount, const INT *lpDx, INT unknown)
{
    (void)unknown;
    typedef BOOL (WINAPI *eto_t)(HDC, int, int, UINT, const RECT *, const WCHAR *, UINT, const INT *);
    static void *s_eto;
    auto pEto = gdi_fn<eto_t>(&s_eto, "gdi32", "ExtTextOutW");
    return pEto ? pEto(hdc, x, y, fuOptions, lprc, lpString, cbCount, lpDx) : FALSE;
}

static WINAPI DWORD tt_LpkGetCharacterPlacement(HDC hdc, const WCHAR *lpString, INT uCount, INT nMaxExtent,
                                                void *lpResults, DWORD dwFlags, INT unused)
{
    (void)unused;
    typedef DWORD (WINAPI *gcp_t)(HDC, const WCHAR *, int, int, void *, DWORD);
    static void *s_gcp;
    auto pGcp = gdi_fn<gcp_t>(&s_gcp, "gdi32", "GetCharacterPlacementW");
    return pGcp ? pGcp(hdc, lpString, uCount, nMaxExtent, lpResults, dwFlags) : 0;
}

static WINAPI BOOL tt_LpkGetTextExtentExPoint(HDC hdc, const WCHAR *lpString, INT cString, INT nMaxExtent,
                                              INT *lpnFit, INT *lpnDx, SIZE *lpSize, DWORD dwFlags, INT unused)
{
    (void)dwFlags; (void)unused;
    typedef BOOL (WINAPI *gte_t)(HDC, const WCHAR *, int, int, int *, int *, SIZE *);
    static void *s_gte;
    auto pGte = gdi_fn<gte_t>(&s_gte, "gdi32", "GetTextExtentExPointW");
    return pGte ? pGte(hdc, lpString, cString, nMaxExtent, lpnFit, lpnDx, lpSize) : FALSE;
}

static WINAPI int tt_LpkDrawTextEx(HDC hdc, int x, int y, const WCHAR *str, int count, BOOL fDraw,
                                   DWORD dwFlags, void *pDTParams, DWORD dwUnknown, int iUnknown)
{
    (void)dwUnknown; (void)iUnknown;
    if (!str) return 0;
    RECT rc{ x, y, x + 0x7FFF, y + 0x7FFF };
    typedef int (WINAPI *dte_t)(HDC, WCHAR *, int, RECT *, UINT, void *);
    static void *s_dte;
    auto pDte = gdi_fn<dte_t>(&s_dte, "user32", "DrawTextExW");
    UINT fmt = (UINT)dwFlags | (fDraw ? 0u : 0x0400u /* DT_CALCRECT */);
    return pDte ? pDte(hdc, (WCHAR *)str, count, &rc, fmt, pDTParams) : 0;
}

static WINAPI void tt_LpkPSMTextOut(HDC hdc, int x, int y, const WCHAR *str, int count, DWORD dwFlags)
{
    (void)dwFlags;
    tt_LpkExtTextOut(hdc, x, y, 0, nullptr, str, (UINT)(count < 0 ? 0 : count), nullptr, 0);
}

static WINAPI DWORD tt_LpkTabbedTextOut(HDC hdc, int x, int y, const WCHAR *str, int count,
                                        int cTabs, const INT *pTabs, int iTabOrigin, BOOL fDraw,
                                        int cxCharWidth, int cyCharHeight, int iCharSet)
{
    (void)cxCharWidth; (void)cyCharHeight; (void)iCharSet;
    if (fDraw) {
        typedef LONG (WINAPI *tto_t)(HDC, int, int, const WCHAR *, int, int, const INT *, int);
        static void *s_tto;
        auto pTto = gdi_fn<tto_t>(&s_tto, "user32", "TabbedTextOutW");
        return pTto ? (DWORD)pTto(hdc, x, y, str, count, cTabs, pTabs, iTabOrigin) : 0;
    }
    typedef DWORD (WINAPI *gtte_t)(HDC, const WCHAR *, int, int, const INT *);
    static void *s_gtte;
    auto pGtte = gdi_fn<gtte_t>(&s_gtte, "user32", "GetTabbedTextExtentW");
    return pGtte ? pGtte(hdc, str, count, cTabs, pTabs) : 0;
}

static WINAPI DWORD tt_LpkUseGDIWidthCache(HDC hdc, const WCHAR *str, int count, DWORD flags, BOOL bReverse)
{
    (void)hdc; (void)str; (void)count; (void)flags; (void)bReverse;
    return 1u;   /* allow standard GDI width cache */
}

static WINAPI void *tt_LpkGetEditControl(void) { return lpk_edit_control_table_get(); }
static WINAPI int tt_LpkpEditControlSize(void *ped, const WCHAR *str, int cch)
{
    (void)ped;
    if (!str || cch <= 0) return 0;
    return cch;
}
static WINAPI BOOL tt_LpkpInitializeEditControl(void *pTable, DWORD cbSize)
{
    if (!pTable || cbSize < sizeof(void *) || !tt_mem_readable(pTable, cbSize)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t n = cbSize < LPK_EC_TABLE_BYTES ? cbSize : LPK_EC_TABLE_BYTES;
    uint8_t tmp[LPK_EC_TABLE_BYTES];
    if (!tt_peek_copy(tmp, pTable, n)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    void *tbl = lpk_edit_control_table_get();
    if (!tbl) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt::SysvScopedLock l(g_lpk_ec_lock);
#ifdef __x86_64__
    memcpy(g_lpk_edit_control_export, tmp, n);
#endif
    memcpy(tbl, tmp, n);
    g_lpk_edit_control_size = (DWORD)n;
    return TRUE;
}

static WINAPI int tt_ftsWordBreak(const WCHAR *text, int iCurrent, int cch, int code, DWORD dwReserved)
{
    (void)dwReserved;
    size_t bytes = 0;
    if (!text || cch <= 0 || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_readable(text, bytes)) return 0;
    auto is_delim = [](WCHAR c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    if (iCurrent < 0) iCurrent = 0;
    if (iCurrent > cch) iCurrent = cch;
    if (code == 2 /* WB_ISDELIMITER */) return (iCurrent < cch && is_delim(text[iCurrent])) ? 1 : 0;
    if (code == 0 /* WB_LEFT */) {
        int i = iCurrent;
        while (i > 0 && is_delim(text[i - 1])) i--;
        while (i > 0 && !is_delim(text[i - 1])) i--;
        return i;
    }
    int i = iCurrent;
    while (i < cch && !is_delim(text[i])) i++;
    while (i < cch && is_delim(text[i])) i++;
    return i;
}

static WINAPI BOOL tt_cGetTTFFromFOT(const WCHAR *pwszFOT, DWORD cwcTTF, WCHAR *pwszTTF,
                                     void *pfl, DWORD cjDesc, WCHAR *pwszDesc, BOOL *pbRemote)
{
    (void)pfl; (void)cjDesc; (void)pwszDesc;
    if (pbRemote && tt_mem_writable(pbRemote, sizeof(BOOL))) *pbRemote = FALSE;
    size_t bytes = 0;
    if (!pwszFOT || !pwszTTF || cwcTTF == 0 ||
        !tt::checked_mul((size_t)cwcTTF, sizeof(WCHAR), &bytes) ||
        !tt_mem_writable(pwszTTF, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pwszTTF[0] = 0;
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static WINAPI BOOL tt_bInitSystemAndFontsDirectoriesW(WCHAR **ppSysDir, WCHAR **ppFontsDir)
{
    static char16_t s_sys[] = u"C:\\windows\\system32";
    static char16_t s_fnt[] = u"C:\\windows\\Fonts";
    if (ppSysDir && tt_mem_writable(ppSysDir, sizeof(void *))) *ppSysDir = (WCHAR *)s_sys;
    if (ppFontsDir && tt_mem_writable(ppFontsDir, sizeof(void *))) *ppFontsDir = (WCHAR *)s_fnt;
    return TRUE;
}

static WINAPI BOOL tt_GdiWaitForTextReady(void) { return TRUE; }

TT_EXPORTS("gdi32", gdi32_font_emf_ext,
    /* Fonts, EUDC, Glyphs, Font Tracking & Enumeration (29) */
    TT_X(AddFontResourceTracking),
    TT_X(AnyLinkedFonts),
    TT_X(EudcLoadLinkW),
    TT_X(EudcUnloadLinkW),
    TT_X(GdiAddFontResourceW),
    TT_X(GdiAddInitialFonts),
    TT_X(GdiConsoleTextOut),
    TT_X(GdiGetVariationStoreDelta),
    TT_X(GdiLoadType1Fonts),
    TT_X(GdiQueryFonts),
    TT_X(GdiSupportsFontChangeEvent),
    TT_X(GetCharABCWidthsFloatI),
    TT_X(GetCharWidthWOW),
    TT_X(GetETM),
    TT_X(GetEUDCTimeStamp),
    TT_X(GetEUDCTimeStampExW),
    TT_X(GetFontAssocStatus),
    TT_X(GetFontResourceInfo),
    TT_X(GetGlyphOutlineWow),
    TT_X(GetHFONT),
    TT_X(GetProcessSessionFonts),
    TT_X(GetStringBitmapA),
    TT_X(GetStringBitmapW),
    TT_X(GetTextExtentExPointWPri),
    TT_X(GetTextFaceAliasW),
    TT_X(QueryFontAssocStatus),
    TT_X(RemoveFontResourceTracking),
    TT_X(SetFontEnumeration),
    TT_X(UnloadNetworkFonts),
    /* EMF Spooling, Forms, Printer, Script, GLS & DeviceCapabilitiesEx (25) */
    TT_X(DeviceCapabilitiesEx),
    TT_X(DeviceCapabilitiesExA),
    TT_X(DeviceCapabilitiesExW),
    TT_X(EndFormPage),
    TT_X(GdiAddGlsBounds),
    TT_X(GdiAddGlsRecord),
    TT_X(GdiArtificialDecrementDriver),
    TT_X(GdiEndDocEMF),
    TT_X(GdiEndPageEMF),
    TT_X(GdiGetPageCount),
    TT_X(GdiGetPageHandle),
    TT_X(GdiPlayDCScript),
    TT_X(GdiPlayEMF),
    TT_X(GdiPlayJournal),
    TT_X(GdiPlayPageEMF),
    TT_X(GdiPlayPrivatePageEMF),
    TT_X(GdiPlayScript),
    TT_X(GdiPrinterThunk),
    TT_X(GdiResetDCEMF),
    TT_X(GdiStartDocEMF),
    TT_X(GdiStartPageEMF),
    TT_X(IsValidEnhMetaRecord),
    TT_X(IsValidEnhMetaRecordOffExt),
    TT_X(StartFormPage),
    TT_X(gdiPlaySpoolStream),
    /* LPK / Complex Script & Font Directory Helpers (14) */
    TT_X(LpkInitialize),
    TT_X(LpkExtTextOut),
    TT_X(LpkGetCharacterPlacement),
    TT_X(LpkGetTextExtentExPoint),
    TT_X(LpkDrawTextEx),
    TT_X(LpkPSMTextOut),
    TT_X(LpkTabbedTextOut),
    TT_X(LpkUseGDIWidthCache),
    TT_X(LpkGetEditControl),
    TT_X(LpkpInitializeEditControl),
    TT_X(ftsWordBreak),
#ifdef __x86_64__
    { "LpkEditControl", (void *)g_lpk_edit_control_export },
#endif
    TT_X(LpkpEditControlSize),
    TT_X(cGetTTFFromFOT),
    TT_X(bInitSystemAndFontsDirectoriesW),
    TT_X(GdiWaitForTextReady))

#ifndef __x86_64__
static tt_export gdi_lpk_data_exp[1];
static tt_export_table gdi_lpk_data_tab = { "gdi32", gdi_lpk_data_exp, 1, NULL };
__attribute__((constructor)) static void gdi_lpk_data_init(void)
{
    void *tbl = lpk_edit_control_table_get();
    if (!tbl) return;
    gdi_lpk_data_exp[0] = { "LpkEditControl", tbl };
    tt_register_exports(&gdi_lpk_data_tab);
}
#endif
