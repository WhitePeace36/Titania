/*
 * uxtheme_ext.cpp: additional Visual Styles (uxtheme.dll) exports — theme property queries,
 * system theme metrics/fonts/brushes, edge/icon drawing, background extent/region/hit-testing,
 * theme attributes, immersive color set queries (ordinals 95 and 98) and theme service state (QueryThemeServices,
 * CheckThemeSignature, RefreshImmersiveColorPolicyState).
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/stdcall_takes.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "user.h"
#include "xwindow.h"
#include "com.h"
#include <pthread.h>
#include <string>
#include <unordered_map>

extern int tt_ux_theme_class(HANDLE h);
extern BOOL tt_ux_is_dialog_texture_enabled(HWND w);

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {

constexpr HRESULT UX_S_OK = 0;
constexpr HRESULT UX_E_POINTER = (HRESULT)0x80004003;
constexpr HRESULT UX_E_INVALIDARG = (HRESULT)0x80070057;
constexpr HRESULT UX_E_HANDLE = (HRESULT)0x80070006;
constexpr HRESULT UX_E_PROP_NOT_FOUND = (HRESULT)0x80070490; /* ERROR_NOT_FOUND / E_PROP_ID_UNSUPPORTED */
constexpr HRESULT UX_E_BAD_HWND = (HRESULT)0x80070578;     /* ERROR_INVALID_WINDOW_HANDLE */

struct MARGINS_ { int cxLeftWidth, cxRightWidth, cyTopHeight, cyBottomHeight; };
struct LOGFONTW_ {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
};
struct NONCLIENTMETRICSW_ {
    UINT cbSize;
    int iBorderWidth, iScrollWidth, iScrollHeight, iCaptionWidth, iCaptionHeight;
    LOGFONTW_ lfCaptionFont;
    int iSmCaptionWidth, iSmCaptionHeight;
    LOGFONTW_ lfSmCaptionFont;
    int iMenuWidth, iMenuHeight;
    LOGFONTW_ lfMenuFont, lfStatusFont, lfMessageFont;
    int iPaddedBorderWidth;
};
struct INTLIST_ { int iValueCount; int iValues[402]; };
struct WTA_OPTIONS_ { DWORD dwFlags; DWORD dwMask; };

static int32_t g_theme_enabled = 1;
static DWORD g_theme_app_props = 0x3u; /* STAP_ALLOW_NONCLIENT | STAP_ALLOW_CONTROLS */
static pthread_mutex_t g_ux_ext_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, DWORD> g_wta_nc_flags;
static uint32_t g_wta_nc_live = 0;

TT_COLD_FN uintptr_t ux_resolve_cold(uintptr_t dll, uintptr_t name)
{
    if (!dll || !name) return 0;
    return (uintptr_t)tt_builtin_lookup((const char *)dll, (const char *)name);
}

template <class F> inline __attribute__((always_inline)) F ux_fn(void **slot, const char *dll, const char *name)
{
    void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!p, 0)) {
        p = (void *)TT_COLD_CALL(ux_resolve_cold, (uintptr_t)dll, (uintptr_t)name);
        if (p) __atomic_store_n(slot, p, __ATOMIC_RELEASE);
    }
    return (F)p;
}

static inline __attribute__((always_inline)) void ux_zero(void *dst, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    if (n) __asm__ volatile("cld\n\trep stosb" : "+D"(d), "+c"(n) : "a"(0) : "memory");
}

WINAPI TT_NOSP bool ux_peek_copy(void *dst, const void *src, size_t n)
{
    return tt_peek_copy(dst, src, n);
}

WINAPI TT_NOSP bool ux_poke_copy(void *dst, const void *src, size_t n)
{
    return tt_poke_copy(dst, src, n);
}

WINAPI TT_NOSP bool ux_peek_wstr_len(const WCHAR *s, size_t max_chars, size_t *len_out)
{
    if (!s) return false;
    for (size_t i = 0; i < max_chars; i++) {
        WCHAR c = 0;
        if (!tt_peek_u16(s + i, &c)) return false;
        if (!c) { if (len_out) *len_out = i; return true; }
    }
    if (len_out) *len_out = max_chars;
    return true;
}

/* Must match UxClass in shell_ext.cpp */
enum {
    UXC_NONE = 0, UXC_BUTTON = 1, UXC_EDIT = 2, UXC_SCROLLBAR = 3, UXC_PROGRESS = 4,
    UXC_TAB = 5, UXC_HEADER = 6, UXC_LISTVIEW = 7, UXC_TREEVIEW = 8, UXC_TRACKBAR = 9,
    UXC_TOOLBAR = 10, UXC_STATUS = 11, UXC_TOOLTIP = 12, UXC_WINDOW = 13, UXC_MENU = 14,
    UXC_REBAR = 15, UXC_COMBOBOX = 16, UXC_SPIN = 17, UXC_TASKDIALOG = 18, UXC_GENERIC = 19,
};

WINAPI TT_NOSP __attribute__((noinline)) int ux_theme_class_ms(HANDLE h)
{
    if (!h) return UXC_NONE;
    return tt_ux_theme_class(h);
}
WINAPI TT_NOSP bool ux_valid_theme(HANDLE h) { return ux_theme_class_ms(h) != UXC_NONE; }

WINAPI TT_NOSP __attribute__((noinline)) bool ux_can_alloc_hw_ms(size_t n)
{
    if (!n) return true;
    return tt::can_alloc_hw(n);
}

int ux_max_part(int cls)
{
    switch (cls) {
    case UXC_BUTTON: return 11;
    case UXC_EDIT: return 9;
    case UXC_SCROLLBAR: return 10;
    case UXC_PROGRESS: return 12;
    case UXC_TAB: return 11;
    case UXC_HEADER: return 7;
    case UXC_LISTVIEW: return 10;
    case UXC_TREEVIEW: return 4;
    case UXC_TRACKBAR: return 10;
    case UXC_TOOLBAR: return 7;
    case UXC_STATUS: return 3;
    case UXC_TOOLTIP: return 7;
    case UXC_WINDOW: return 37;
    case UXC_MENU: return 26;
    case UXC_REBAR: return 8;
    case UXC_COMBOBOX: return 8;
    case UXC_SPIN: return 4;
    case UXC_TASKDIALOG: return 22;
    default: return 16;
    }
}

WINAPI TT_NOSP bool ux_valid_dc(HDC dc)
{
    if (!dc) return false;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot_;
    auto fn = ux_fn<got_t>(&slot_, "gdi32", "GetObjectType");
    return fn && fn(dc) != 0;
}

WINAPI TT_NOSP int ux_sys_metric(int idx)
{
    typedef int (WINAPI *gsm_t)(int);
    static void *slot_;
    auto fn = ux_fn<gsm_t>(&slot_, "user32", "GetSystemMetrics");
    return fn ? fn(idx) : 0;
}

WINAPI TT_NOSP bool ux_copy_wstr(LPWSTR dst, int cchMax, const WCHAR *src)
{
    if (!dst || cchMax <= 0) return false;
    size_t len = 0;
    while (src[len]) len++;
    if ((int)len >= cchMax) {
        if (cchMax > 1) (void)tt_probe_poke_copy(dst, src, (size_t)(cchMax - 1) * sizeof(WCHAR));
        WCHAR z = 0;
        (void)tt_probe_poke_copy(dst + cchMax - 1, &z, sizeof(WCHAR));
        return false;
    }
    (void)tt_probe_poke_copy(dst, src, (len + 1) * sizeof(WCHAR));
    return true;
}

WINAPI TT_NOSP void ux_default_logfont(LOGFONTW_ *lf, int font_id)
{
    ux_zero(lf, sizeof *lf);
    typedef BOOL (WINAPI *spi_t)(UINT, UINT, void *, UINT);
    static void *slot_;
    auto spi = ux_fn<spi_t>(&slot_, "user32", "SystemParametersInfoW");
    if (font_id == 806 /* TMT_ICONTITLEFONT */ && spi) {
        if (spi(0x001F /* SPI_GETICONTITLELOGFONT */, sizeof(LOGFONTW_), lf, 0)) return;
    }
    NONCLIENTMETRICSW_ ncm;
    ux_zero(&ncm, sizeof ncm);
    ncm.cbSize = sizeof(ncm) - sizeof(int); /* Windows XP/Vista compatible base size */
    if (spi && spi(0x0029 /* SPI_GETNONCLIENTMETRICS */, ncm.cbSize, &ncm, 0)) {
        switch (font_id) {
        case 801 /* TMT_CAPTIONFONT */:      *lf = ncm.lfCaptionFont; return;
        case 802 /* TMT_SMALLCAPTIONFONT */: *lf = ncm.lfSmCaptionFont; return;
        case 803 /* TMT_MENUFONT */:         *lf = ncm.lfMenuFont; return;
        case 804 /* TMT_STATUSFONT */:       *lf = ncm.lfStatusFont; return;
        case 805 /* TMT_MSGBOXFONT */:
        default:                             *lf = ncm.lfMessageFont; return;
        }
    }
    lf->lfHeight = -12;
    lf->lfWeight = (font_id == 801 || font_id == 802) ? 700 : 400;
    lf->lfCharSet = 1; /* DEFAULT_CHARSET */
    static const WCHAR face[] = { 'S','e','g','o','e',' ','U','I',0 };
    for (size_t i = 0; i < sizeof(face) / sizeof(face[0]); i++) lf->lfFaceName[i] = face[i];
}

WINAPI TT_NOSP bool ux_wstr_ieq(const WCHAR *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        WCHAR ca = *a++, cb = (WCHAR)(unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return false;
    }
    return *a == 0 && *b == 0;
}

} // namespace

static WINAPI TT_NOSP HRESULT tt_DrawThemeEdge(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, const RECT *pDestRect, UINT uEdge, UINT uFlags, RECT *pContentRect)
{
    (void)iPartId; (void)iStateId;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    RECT rc;
    if (!pDestRect || !ux_peek_copy(&rc, pDestRect, sizeof(RECT))) return UX_E_POINTER;
    if (!ux_valid_dc(hdc)) return UX_E_INVALIDARG;
    if (pContentRect && !tt_mem_writable(pContentRect, sizeof(RECT))) return UX_E_POINTER;
    typedef BOOL (WINAPI *de_t)(HDC, RECT *, UINT, UINT);
    static void *slot_;
    auto fn = ux_fn<de_t>(&slot_, "user32", "DrawEdge");
    if (fn) fn(hdc, &rc, uEdge, uFlags);
    if (pContentRect) *pContentRect = rc;
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_DrawThemeIcon(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, const RECT *pRect, HANDLE himl, int iImageIndex)
{
    (void)iPartId; (void)iStateId;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    RECT rc;
    if (!pRect || !ux_peek_copy(&rc, pRect, sizeof(RECT))) return UX_E_POINTER;
    if (!ux_valid_dc(hdc) || !himl) return UX_E_INVALIDARG;
    typedef BOOL (WINAPI *ild_t)(HANDLE, int, HDC, int, int, int, int, DWORD, DWORD, UINT);
    static void *slot_;
    auto fn = ux_fn<ild_t>(&slot_, "comctl32", "ImageList_DrawEx");
    if (!fn) return (HRESULT)0x80004005;
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    return fn(himl, iImageIndex, hdc, rc.left, rc.top, w > 0 ? w : 0, h > 0 ? h : 0, 0xFFFFFFFFu, 0xFFFFFFFFu, 1 /* ILD_TRANSPARENT */) ? UX_S_OK : (HRESULT)0x80004005;
}

static WINAPI HRESULT tt_EnableTheming(BOOL fEnable)
{
    __atomic_store_n(&g_theme_enabled, fEnable ? 1 : 0, __ATOMIC_RELEASE);
    return UX_S_OK;
}

static WINAPI DWORD tt_GetThemeAppProperties(void)
{
    tt_set_last_error(0);
    return __atomic_load_n(&g_theme_app_props, __ATOMIC_ACQUIRE);
}

static WINAPI void tt_SetThemeAppProperties(DWORD dwFlags)
{
    tt_set_last_error(0);
    __atomic_store_n(&g_theme_app_props, dwFlags, __ATOMIC_RELEASE);
}

static WINAPI TT_NOSP HRESULT tt_GetThemeBackgroundExtent(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, const RECT *pContentRect, RECT *pExtentRect)
{
    if (!pContentRect || !pExtentRect) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    RECT content;
    if (!ux_peek_copy(&content, pContentRect, sizeof(RECT)) || !tt_mem_writable(pExtentRect, sizeof(RECT)))
        return UX_E_POINTER;
    typedef HRESULT (WINAPI *cr_t)(HANDLE, HDC, int, int, const RECT *, RECT *);
    static void *slot_;
    auto fn = ux_fn<cr_t>(&slot_, "uxtheme", "GetThemeBackgroundContentRect");
    RECT probe = { 100, 100, 200, 200 }, inner = probe;
    if (fn && fn(hTheme, hdc, iPartId, iStateId, &probe, &inner) == UX_S_OK) {
        pExtentRect->left = content.left - (inner.left - probe.left);
        pExtentRect->top = content.top - (inner.top - probe.top);
        pExtentRect->right = content.right + (probe.right - inner.right);
        pExtentRect->bottom = content.bottom + (probe.bottom - inner.bottom);
    } else {
        *pExtentRect = content;
    }
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeBackgroundRegion(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, const RECT *pRect, HANDLE *pRegion)
{
    (void)hdc;
    if (!pRect || !pRegion) return UX_E_POINTER;
    int cls = ux_theme_class_ms(hTheme);
    if (!cls) return UX_E_HANDLE;
    RECT rc = {};
    if (!ux_peek_copy(&rc, pRect, sizeof(rc)) || !tt_mem_writable(pRegion, sizeof(HANDLE)))
        return UX_E_POINTER;
    /* Parts with TMT_BGTYPE == BT_NONE (e.g. Rebar RP_BAND) have no region: E_UNEXPECTED without modifying *pRegion */
    if (cls == UXC_REBAR && iPartId == 3 /* RP_BAND */)
        return (HRESULT)0x8000FFFFu;   /* E_UNEXPECTED */
    (void)iStateId;
    typedef HANDLE (WINAPI *crr_t)(int, int, int, int);
    static void *slot_;
    auto fn = ux_fn<crr_t>(&slot_, "gdi32", "CreateRectRgn");
    HANDLE rgn = fn ? fn(rc.left, rc.top, rc.right, rc.bottom) : nullptr;
    if (!ux_poke_copy(pRegion, &rgn, sizeof(rgn))) {
        if (rgn) {
            typedef BOOL (WINAPI *do_t)(HANDLE);
            static void *do_slot_;
            if (auto pDo = ux_fn<do_t>(&do_slot_, "gdi32", "DeleteObject")) pDo(rgn);
        }
        return UX_E_POINTER;
    }
    return rgn ? UX_S_OK : (HRESULT)0x8007000E;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeBitmap(HANDLE hTheme, int iPartId, int iStateId, int iPropId, ULONG dwFlags, HANDLE *phBitmap)
{
    (void)dwFlags;
    if (!phBitmap) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    HANDLE zero = nullptr;
    if (!ux_poke_copy(phBitmap, &zero, sizeof(zero))) return UX_E_POINTER;
    if (iPropId != 0 && iPropId != 2 /* TMT_DIBDATA */ && iPropId != 8 /* TMT_GLYPHDIBDATA */ && iPropId != 3001 /* TMT_IMAGEFILE */)
        return UX_E_PROP_NOT_FOUND;
    typedef HRESULT (WINAPI *gps_t)(HANDLE, HDC, int, int, const RECT *, int, SIZE *);
    typedef HRESULT (WINAPI *dtb_t)(HANDLE, HDC, int, int, const RECT *, const RECT *);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    static void *s1, *s2, *s3, *s4, *s5, *s6;
    auto pGps = ux_fn<gps_t>(&s1, "uxtheme", "GetThemePartSize");
    auto pDtb = ux_fn<dtb_t>(&s2, "uxtheme", "DrawThemeBackground");
    auto pCcdc = ux_fn<ccdc_t>(&s3, "gdi32", "CreateCompatibleDC");
    auto pCdib = ux_fn<cdib_t>(&s4, "gdi32", "CreateDIBSection");
    auto pSo = ux_fn<so_t>(&s5, "gdi32", "SelectObject");
    auto pDdc = ux_fn<ddc_t>(&s6, "gdi32", "DeleteDC");
    SIZE sz = { 16, 16 };
    if (pGps) pGps(hTheme, nullptr, iPartId, iStateId, nullptr, 1 /* TS_TRUE */, &sz);
    if (sz.cx <= 0) sz.cx = 16;
    if (sz.cy <= 0) sz.cy = 16;
    size_t px = 0, dib_bytes = 0;
    if (__builtin_mul_overflow((size_t)sz.cx, (size_t)sz.cy, &px) ||
        __builtin_mul_overflow(px, (size_t)4, &dib_bytes) ||
        !ux_can_alloc_hw_ms(dib_bytes))
        return (HRESULT)0x8007000E;
    HDC dc = pCcdc ? pCcdc(nullptr) : nullptr;
    if (!dc) return (HRESULT)0x8007000E;
    struct { DWORD biSize; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bi = { 40, sz.cx, -sz.cy, 1, 32, 0, 0, 0, 0, 0, 0 };
    void *bits = nullptr;
    HANDLE bmp = pCdib ? pCdib(dc, &bi, 0, &bits, nullptr, 0) : nullptr;
    if (!bmp) { if (pDdc) pDdc(dc); return (HRESULT)0x8007000E; }
    HANDLE old = pSo(dc, bmp);
    RECT rc = { 0, 0, sz.cx, sz.cy };
    if (pDtb) pDtb(hTheme, dc, iPartId, iStateId, &rc, nullptr);
    pSo(dc, old);
    pDdc(dc);
    if (!ux_poke_copy(phBitmap, &bmp, sizeof(bmp))) {
        typedef BOOL (WINAPI *do_t)(HANDLE);
        static void *s7;
        if (auto pDo = ux_fn<do_t>(&s7, "gdi32", "DeleteObject")) pDo(bmp);
        return UX_E_POINTER;
    }
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeBool(HANDLE hTheme, int iPartId, int iStateId, int iPropId, BOOL *pfVal)
{
    (void)iStateId;
    if (!pfVal) return UX_E_POINTER;
    int cls = ux_theme_class_ms(hTheme);
    if (!cls) return UX_E_HANDLE;
    if (!tt_mem_writable(pfVal, sizeof(BOOL))) return UX_E_POINTER;
    switch (iPropId) {
    case 1001 /* TMT_FLATMENUS */:
    case 2202 /* TMT_AUTOSIZE */:
    case 2204 /* TMT_COMPOSITED */:
    case 2205 /* TMT_BGFILL */:
    case 2206 /* TMT_GLYPHTRANSPARENT */:
    case 2207 /* TMT_GLYPHONLY */:
    case 2212 /* TMT_SOURCEGROW */:
        *pfVal = TRUE;
        return UX_S_OK;
    case 2201 /* TMT_TRANSPARENT */:
        if (cls == UXC_SPIN) return UX_E_PROP_NOT_FOUND;
        if ((cls == UXC_SCROLLBAR && (iPartId == 1 /* SBP_ARROWBTN */ || iPartId == 10 /* SBP_SIZEBOX */)) ||
            (cls == UXC_HEADER && iPartId == 5 /* HP_HEADERDROPDOWN */)) {
            *pfVal = TRUE;
            return UX_S_OK;
        }
        *pfVal = FALSE;
        return UX_S_OK;
    case 2203 /* TMT_BORDERONLY */:
    case 2208 /* TMT_ALWAYSSHOWSIZINGBAR */:
    case 2209 /* TMT_MIRRORIMAGE */:
    case 2210 /* TMT_UNIFORMSIZING */:
    case 2211 /* TMT_INTEGRALSIZING */:
    case 2213 /* TMT_SOURCESHRINK */:
    case 2220 /* TMT_USERPICTURE */:
        *pfVal = FALSE;
        return UX_S_OK;
    default:
        return UX_E_PROP_NOT_FOUND;
    }
}

static WINAPI TT_NOSP HRESULT tt_GetThemeDocumentationProperty(LPCWSTR pszThemeName, LPCWSTR pszPropertyName, LPWSTR pszValueBuff, int cchMaxValChars)
{
    if (!pszThemeName || !pszPropertyName || !pszValueBuff) return UX_E_POINTER;
    size_t tlen = 0, plen = 0;
    if (!ux_peek_wstr_len(pszThemeName, 32768, &tlen) || !ux_peek_wstr_len(pszPropertyName, 260, &plen)) return UX_E_POINTER;
    if (cchMaxValChars <= 0 || tlen == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return UX_E_INVALIDARG; }
    WCHAR prop_w[16];
    const WCHAR *val = nullptr;
    static const WCHAR v_disp[] = { 'W','i','n','d','o','w','s',' ','A','e','r','o',0 };
    static const WCHAR v_comp[] = { 'M','i','c','r','o','s','o','f','t',' ','C','o','r','p','o','r','a','t','i','o','n',0 };
    static const WCHAR v_ver[]  = { '1','.','0',0 };
    static const WCHAR v_empty[] = { 0 };
    if (plen < 16) {
        if (plen && !ux_peek_copy(prop_w, pszPropertyName, plen * sizeof(WCHAR))) return UX_E_POINTER;
        prop_w[plen] = 0;
        if (ux_wstr_ieq(prop_w, "DisplayName") || ux_wstr_ieq(prop_w, "Tooltip") || ux_wstr_ieq(prop_w, "Description"))
            val = v_disp;
        else if (ux_wstr_ieq(prop_w, "Company") || ux_wstr_ieq(prop_w, "Author") || ux_wstr_ieq(prop_w, "Copyright"))
            val = v_comp;
        else if (ux_wstr_ieq(prop_w, "Version"))
            val = v_ver;
        else if (ux_wstr_ieq(prop_w, "URL"))
            val = v_empty;
    }
    if (!val) {
        tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
        return (HRESULT)0x80070002u;
    }
    size_t vlen = 0;
    while (val[vlen]) vlen++;
    size_t write_cch = vlen + 1;
    if (write_cch > (size_t)cchMaxValChars) write_cch = (size_t)cchMaxValChars;
    if (!tt_mem_writable(pszValueBuff, write_cch * sizeof(WCHAR))) return UX_E_POINTER;
    return ux_copy_wstr(pszValueBuff, cchMaxValChars, val) ? UX_S_OK : (HRESULT)0x8007007A /* ERROR_INSUFFICIENT_BUFFER */;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeEnumValue(HANDLE hTheme, int iPartId, int iStateId, int iPropId, int *piVal)
{
    (void)iStateId;
    if (!piVal) return UX_E_POINTER;
    int cls = ux_theme_class_ms(hTheme);
    if (!cls) return UX_E_HANDLE;
    if (!tt_mem_writable(piVal, sizeof(int))) return UX_E_POINTER;
    switch (iPropId) {
    case 4001 /* TMT_BGTYPE */:
        *piVal = (cls == UXC_REBAR && iPartId == 3 /* RP_BAND */) ? 2 /* BT_NONE */ : 1 /* BT_BORDERFILL */;
        return UX_S_OK;
    case 4002 /* TMT_BORDERTYPE */:       *piVal = 0 /* BT_RECT */; return UX_S_OK;
    case 4003 /* TMT_FILLTYPE */:         *piVal = 0 /* FT_SOLID */; return UX_S_OK;
    case 4004 /* TMT_SIZINGTYPE */:       *piVal = 1 /* ST_STRETCH */; return UX_S_OK;
    case 4005 /* TMT_HALIGN */:           *piVal = 0 /* HA_LEFT */; return UX_S_OK;
    case 4006 /* TMT_CONTENTALIGNMENT */: *piVal = 0 /* CA_LEFT */; return UX_S_OK;
    case 4007 /* TMT_VALIGN */:           *piVal = 1 /* VA_CENTER */; return UX_S_OK;
    case 4008 /* TMT_OFFSETTYPE */:       *piVal = 0 /* OT_TOPLEFT */; return UX_S_OK;
    case 4009 /* TMT_ICONEFFECT */:       *piVal = 0 /* ICE_NONE */; return UX_S_OK;
    case 4010 /* TMT_TEXTSHADOWTYPE */:   *piVal = 0 /* TST_NONE */; return UX_S_OK;
    case 4011 /* TMT_IMAGELAYOUT */:      *piVal = 0 /* IL_VERTICAL */; return UX_S_OK;
    case 4012 /* TMT_GLYPHTYPE */:
        if (cls == UXC_SCROLLBAR && iPartId == 10 /* SBP_SIZEBOX */) return UX_E_PROP_NOT_FOUND;
        *piVal = 0 /* GT_NONE */; return UX_S_OK;
    case 4013 /* TMT_IMAGESELECTTYPE */:  *piVal = 0 /* IST_NONE */; return UX_S_OK;
    case 4014 /* TMT_GLYPHFONTSIZINGTYPE */: *piVal = 0; return UX_S_OK;
    case 4015 /* TMT_TRUESIZESCALINGTYPE */: *piVal = 0; return UX_S_OK;
    default: return UX_E_PROP_NOT_FOUND;
    }
}

static WINAPI TT_NOSP HRESULT tt_GetThemeFilename(HANDLE hTheme, int iPartId, int iStateId, int iPropId, LPWSTR pszThemeFileName, int cchMaxBuffChars)
{
    (void)iPartId; (void)iStateId; (void)iPropId;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!pszThemeFileName || cchMaxBuffChars <= 0) return UX_E_INVALIDARG;
    if (!tt_mem_writable(pszThemeFileName, sizeof(WCHAR))) return UX_E_POINTER;
    pszThemeFileName[0] = 0;
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeFont(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, int iPropId, LOGFONTW_ *pFont)
{
    (void)iStateId;
    if (!pFont) return UX_E_POINTER;
    int cls = ux_theme_class_ms(hTheme);
    if (!cls) return UX_E_HANDLE;
    if (!tt_mem_writable(pFont, sizeof(LOGFONTW_))) return UX_E_POINTER;
    if (iPropId == 210 /* TMT_FONT */ || iPropId == 2601 /* TMT_GLYPHFONT */ || (iPropId >= 801 && iPropId <= 806)) {
        ux_default_logfont(pFont, (iPropId >= 801 && iPropId <= 806) ? iPropId : 805);
        if (iPropId == 210 /* TMT_FONT */) {
            typedef int (WINAPI *gdc_t)(HDC, int);
            static void *slot_;
            auto gdc = ux_fn<gdc_t>(&slot_, "gdi32", "GetDeviceCaps");
            int dpi_y = (hdc && gdc) ? gdc(hdc, 90 /* LOGPIXELSY */) : 96;
            if (dpi_y <= 0) dpi_y = 96;
            int pt = ((cls == UXC_TASKDIALOG && iPartId == 2 /* TDLG_MAININSTRUCTIONPANE */) ||
                      (cls == UXC_TOOLTIP && iPartId == 4 /* TTP_BALLOONTITLE */)) ? 12 : 9;
            pFont->lfHeight = -((pt * dpi_y + 36) / 72);
        }
        return UX_S_OK;
    }
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeInt(HANDLE hTheme, int iPartId, int iStateId, int iPropId, int *piVal)
{
    (void)iPartId; (void)iStateId;
    if (!piVal) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!tt_mem_writable(piVal, sizeof(int))) return UX_E_POINTER;
    switch (iPropId) {
    case 2401 /* TMT_IMAGECOUNT */:            *piVal = 4; return UX_S_OK;
    case 2402 /* TMT_ALPHALEVEL */:            *piVal = 255; return UX_S_OK;
    case 2403 /* TMT_BORDERSIZE */:            *piVal = 1; return UX_S_OK;
    case 2404 /* TMT_ROUNDCORNERWIDTH */:      *piVal = 2; return UX_S_OK;
    case 2405 /* TMT_ROUNDCORNERHEIGHT */:     *piVal = 2; return UX_S_OK;
    case 2406 /* TMT_GRADIENTRATIO1 */:        *piVal = 100; return UX_S_OK;
    case 2407 /* TMT_GRADIENTRATIO2 */:
    case 2408 /* TMT_GRADIENTRATIO3 */:
    case 2409 /* TMT_GRADIENTRATIO4 */:
    case 2410 /* TMT_GRADIENTRATIO5 */:        *piVal = 0; return UX_S_OK;
    case 2411 /* TMT_PROGRESSCHUNKSIZE */:     *piVal = 8; return UX_S_OK;
    case 2412 /* TMT_PROGRESSSPACESIZE */:     *piVal = 2; return UX_S_OK;
    case 2413 /* TMT_SATURATION */:            *piVal = 0; return UX_S_OK;
    case 2414 /* TMT_TEXTBORDERSIZE */:        *piVal = 0; return UX_S_OK;
    case 2415 /* TMT_ALPHATHRESHOLD */:        *piVal = 128; return UX_S_OK;
    case 2416 /* TMT_WIDTH */:                 *piVal = 16; return UX_S_OK;
    case 2417 /* TMT_HEIGHT */:                *piVal = 16; return UX_S_OK;
    case 2418 /* TMT_GLYPHINDEX */:            *piVal = 0; return UX_S_OK;
    case 2419 /* TMT_TRUESIZESTRETCHMARK */:   *piVal = 0; return UX_S_OK;
    case 2420 /* TMT_MINDPI1 */:               *piVal = 96; return UX_S_OK;
    case 2425 /* TMT_TEXTGLOWSIZE */:          *piVal = 0; return UX_S_OK;
    case 2428 /* TMT_GLOWINTENSITY */:         *piVal = 0; return UX_S_OK;
    case 1301 /* TMT_MINCOLORDEPTH */:         *piVal = 16; return UX_S_OK;
    default: return UX_E_PROP_NOT_FOUND;
    }
}

static WINAPI TT_NOSP HRESULT tt_GetThemeIntList(HANDLE hTheme, int iPartId, int iStateId, int iPropId, INTLIST_ *pIntList)
{
    (void)iStateId;
    if (!pIntList) return UX_E_POINTER;
    int cls = ux_theme_class_ms(hTheme);
    if (!cls) return UX_E_HANDLE;
    if (!tt_mem_writable(pIntList, sizeof(int) * 2)) return UX_E_POINTER;
    if (iPropId == 6000 /* TMT_TRANSITIONDURATIONS */ && cls == UXC_BUTTON && iPartId == 1 /* BP_PUSHBUTTON */) {
        /* 6-state Aero push-button transition duration matrix: [state_count, d(1,1)..d(6,6)] */
        static const int kPushBtnDur[37] = {
            6,
            0, 100, 100, 0, 100, 0,
            250, 0, 100, 0, 250, 0,
            250, 100, 0, 0, 250, 0,
            0, 0, 0, 0, 0, 0,
            100, 100, 100, 0, 0, 0,
            0, 0, 0, 0, 0, 0,
        };
        if (!tt_mem_writable(pIntList, sizeof(int) * 38)) return UX_E_POINTER;
        pIntList->iValueCount = 37;
        if (!ux_poke_copy(pIntList->iValues, kPushBtnDur, sizeof kPushBtnDur)) return UX_E_POINTER;
        return UX_S_OK;
    }
    pIntList->iValueCount = 0;
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeMargins(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, int iPropId, RECT *prc, MARGINS_ *pMargins)
{
    if (!pMargins) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!tt_mem_writable(pMargins, sizeof(MARGINS_))) return UX_E_POINTER;
    RECT probe = { 0, 0, 100, 100 };
    if (prc && !ux_peek_copy(&probe, prc, sizeof(RECT))) return UX_E_POINTER;
    if (iPropId != 3601 /* TMT_SIZINGMARGINS */ && iPropId != 3602 /* TMT_CONTENTMARGINS */ && iPropId != 3603 /* TMT_CAPTIONMARGINS */)
        return UX_E_PROP_NOT_FOUND;
    typedef HRESULT (WINAPI *cr_t)(HANDLE, HDC, int, int, const RECT *, RECT *);
    static void *slot_;
    auto fn = ux_fn<cr_t>(&slot_, "uxtheme", "GetThemeBackgroundContentRect");
    RECT inner = probe;
    if (fn && fn(hTheme, hdc, iPartId, iStateId, &probe, &inner) == UX_S_OK) {
        pMargins->cxLeftWidth = inner.left - probe.left;
        pMargins->cxRightWidth = probe.right - inner.right;
        pMargins->cyTopHeight = inner.top - probe.top;
        pMargins->cyBottomHeight = probe.bottom - inner.bottom;
    } else {
        *pMargins = { 2, 2, 2, 2 };
    }
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeMetric(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, int iPropId, int *piVal)
{
    (void)hdc;
    if (!piVal) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!tt_mem_writable(piVal, sizeof(int))) return UX_E_POINTER;
    switch (iPropId) {
    case 1201 /* TMT_SIZINGBORDERWIDTH */: *piVal = ux_sys_metric(32 /* SM_CXSIZEFRAME */); return UX_S_OK;
    case 1202 /* TMT_SCROLLBARWIDTH */:    *piVal = ux_sys_metric(2 /* SM_CXVSCROLL */); return UX_S_OK;
    case 1203 /* TMT_SCROLLBARHEIGHT */:   *piVal = ux_sys_metric(3 /* SM_CYHSCROLL */); return UX_S_OK;
    case 1204 /* TMT_CAPTIONBARWIDTH */:   *piVal = ux_sys_metric(30 /* SM_CXSIZE */); return UX_S_OK;
    case 1205 /* TMT_CAPTIONBARHEIGHT */:  *piVal = ux_sys_metric(4 /* SM_CYCAPTION */); return UX_S_OK;
    case 1206 /* TMT_SMCAPTIONBARWIDTH */: *piVal = ux_sys_metric(52 /* SM_CXSMSIZE */); return UX_S_OK;
    case 1207 /* TMT_SMCAPTIONBARHEIGHT */:*piVal = ux_sys_metric(51 /* SM_CYSMCAPTION */); return UX_S_OK;
    case 1208 /* TMT_MENUBARWIDTH */:      *piVal = ux_sys_metric(54 /* SM_CXMENUSIZE */); return UX_S_OK;
    case 1209 /* TMT_MENUBARHEIGHT */:     *piVal = ux_sys_metric(15 /* SM_CYMENU */); return UX_S_OK;
    case 1210 /* TMT_PADDEDBORDERWIDTH */: *piVal = ux_sys_metric(92 /* SM_CXPADDEDBORDER */); return UX_S_OK;
    default: return tt_GetThemeInt(hTheme, iPartId, iStateId, iPropId, piVal);
    }
}

static WINAPI TT_NOSP HRESULT tt_GetThemePosition(HANDLE hTheme, int iPartId, int iStateId, int iPropId, POINT *pPoint)
{
    (void)iPartId; (void)iStateId;
    if (!pPoint) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!tt_mem_writable(pPoint, sizeof(POINT))) return UX_E_POINTER;
    switch (iPropId) {
    case 3401 /* TMT_OFFSET */:
    case 3402 /* TMT_TEXTSHADOWOFFSET */:
    case 3403 /* TMT_MINSIZE */:
    case 3404 /* TMT_MINSIZE1 */:
    case 3405 /* TMT_MINSIZE2 */:
    case 3406 /* TMT_MINSIZE3 */:
    case 3407 /* TMT_MINSIZE4 */:
    case 3408 /* TMT_MINSIZE5 */:
    case 3409 /* TMT_NORMALSIZE */:
        pPoint->x = 0; pPoint->y = 0;
        return UX_S_OK;
    default:
        return UX_E_PROP_NOT_FOUND;
    }
}

static WINAPI TT_NOSP HRESULT tt_GetThemePropertyOrigin(HANDLE hTheme, int iPartId, int iStateId, int iPropId, int *pOrigin)
{
    if (!pOrigin) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!tt_mem_writable(pOrigin, sizeof(int))) return UX_E_POINTER;
    DWORD c = 0;
    typedef HRESULT (WINAPI *gtc_t)(HANDLE, int, int, int, DWORD *);
    static void *slot_;
    auto fn = ux_fn<gtc_t>(&slot_, "uxtheme", "GetThemeColor");
    if (fn && fn(hTheme, iPartId, iStateId, iPropId, &c) == UX_S_OK) {
        *pOrigin = (iStateId > 0) ? 0 /* PO_STATE */ : (iPartId > 0 ? 1 /* PO_PART */ : 2 /* PO_CLASS */);
        return UX_S_OK;
    }
    int v = 0;
    if (tt_GetThemeInt(hTheme, iPartId, iStateId, iPropId, &v) == UX_S_OK ||
        tt_GetThemeEnumValue(hTheme, iPartId, iStateId, iPropId, &v) == UX_S_OK ||
        tt_GetThemeBool(hTheme, iPartId, iStateId, iPropId, &v) == UX_S_OK) {
        *pOrigin = 2 /* PO_CLASS */;
        return UX_S_OK;
    }
    *pOrigin = 4 /* PO_NOTFOUND */;
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeRect(HANDLE hTheme, int iPartId, int iStateId, int iPropId, RECT *pRect)
{
    (void)iPartId; (void)iStateId;
    if (!pRect) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!tt_mem_writable(pRect, sizeof(RECT))) return UX_E_POINTER;
    if (iPropId == 5002 /* TMT_DEFAULTPANESIZE */) {
        *pRect = { 0, 0, 100, 24 };
        return UX_S_OK;
    }
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeStream(HANDLE hTheme, int iPartId, int iStateId, int iPropId, void **ppvStream, DWORD *pcbStream, HINSTANCE hInst)
{
    (void)iPartId; (void)iStateId; (void)iPropId; (void)hInst;
    if (!ppvStream) return UX_E_POINTER;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!tt_mem_writable(ppvStream, sizeof(void *))) return UX_E_POINTER;
    *ppvStream = nullptr;
    if (pcbStream) {
        if (!tt_mem_writable(pcbStream, sizeof(DWORD))) return UX_E_POINTER;
        *pcbStream = 0;
    }
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeString(HANDLE hTheme, int iPartId, int iStateId, int iPropId, LPWSTR pszBuff, int cchMaxBuffChars)
{
    (void)iPartId; (void)iStateId;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!pszBuff || cchMaxBuffChars <= 0) return UX_E_INVALIDARG;
    if (iPropId == 601 /* TMT_DISPLAYNAME */ || iPropId == 3201 /* TMT_TEXT */) {
        static const WCHAR aero[] = { 'A','e','r','o',0 };
        size_t write_cch = 5 < (size_t)cchMaxBuffChars ? 5 : (size_t)cchMaxBuffChars;
        if (!tt_mem_writable(pszBuff, write_cch * sizeof(WCHAR))) return UX_E_POINTER;
        return ux_copy_wstr(pszBuff, cchMaxBuffChars, aero) ? UX_S_OK : (HRESULT)0x8007007A;
    }
    if (!tt_mem_writable(pszBuff, sizeof(WCHAR))) return UX_E_POINTER;
    pszBuff[0] = 0;
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP BOOL tt_GetThemeSysBool(HANDLE hTheme, int iBoolID)
{
    if (hTheme && !ux_valid_theme(hTheme)) { tt_set_last_error(0x80070006u /* E_HANDLE */); return FALSE; }
    tt_set_last_error(0);
    if (iBoolID == 1001 /* TMT_FLATMENUS */) return TRUE;
    return FALSE;
}

static WINAPI TT_NOSP HANDLE tt_GetThemeSysColorBrush(HANDLE hTheme, int iColorID)
{
    if (hTheme && !ux_valid_theme(hTheme)) { tt_set_last_error(0x80070006u /* E_HANDLE */); return nullptr; }
    typedef DWORD (WINAPI *gtsc_t)(HANDLE, int);
    typedef HANDLE (WINAPI *csb_t)(DWORD);
    static void *s1, *s2;
    auto pGtsc = ux_fn<gtsc_t>(&s1, "uxtheme", "GetThemeSysColor");
    auto pCsb = ux_fn<csb_t>(&s2, "gdi32", "CreateSolidBrush");
    DWORD c = pGtsc ? pGtsc(hTheme, iColorID) : 0;
    return pCsb ? pCsb(c) : nullptr;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeSysFont(HANDLE hTheme, int iFontID, LOGFONTW_ *plf)
{
    if (hTheme && !ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!plf || !tt_mem_writable(plf, sizeof(LOGFONTW_))) return UX_E_POINTER;
    if (iFontID < 801 || iFontID > 806) return UX_E_INVALIDARG;
    ux_default_logfont(plf, iFontID);
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeSysInt(HANDLE hTheme, int iIntID, int *piValue)
{
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!piValue || !tt_mem_writable(piValue, sizeof(int))) return UX_E_POINTER;
    if (iIntID == 1301 /* TMT_MINCOLORDEPTH */) { *piValue = 16; return UX_S_OK; }
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP int tt_GetThemeSysSize(HANDLE hTheme, int iSizeID)
{
    if (hTheme && !ux_valid_theme(hTheme)) { tt_set_last_error(0x80070006u /* E_HANDLE */); return 0; }
    tt_set_last_error(0);
    switch (iSizeID) {
    case 1201 /* TMT_SIZINGBORDERWIDTH */: return ux_sys_metric(32 /* SM_CXSIZEFRAME */);
    case 1202 /* TMT_SCROLLBARWIDTH */:    return ux_sys_metric(2 /* SM_CXVSCROLL */);
    case 1203 /* TMT_SCROLLBARHEIGHT */:   return ux_sys_metric(3 /* SM_CYHSCROLL */);
    case 1204 /* TMT_CAPTIONBARWIDTH */:   return ux_sys_metric(30 /* SM_CXSIZE */);
    case 1205 /* TMT_CAPTIONBARHEIGHT */:  return ux_sys_metric(4 /* SM_CYCAPTION */);
    case 1206 /* TMT_SMCAPTIONBARWIDTH */: return ux_sys_metric(52 /* SM_CXSMSIZE */);
    case 1207 /* TMT_SMCAPTIONBARHEIGHT */:return ux_sys_metric(51 /* SM_CYSMCAPTION */);
    case 1208 /* TMT_MENUBARWIDTH */:      return ux_sys_metric(54 /* SM_CXMENUSIZE */);
    case 1209 /* TMT_MENUBARHEIGHT */:     return ux_sys_metric(15 /* SM_CYMENU */);
    case 1210 /* TMT_PADDEDBORDERWIDTH */: return ux_sys_metric(92 /* SM_CXPADDEDBORDER */);
    case 30: case 31: return 22;   /* SM_CX/CYSIZE: Win11 26100 gives the caption button size, 22 at 96 DPI */
    case 5: case 2: case 3: case 52: case 53: case 54: case 55: case 92:   /* the documented iSizeID set */
        return ux_sys_metric(iSizeID);
    default:
        if (hTheme) { tt_set_last_error(0x80070057u /* E_INVALIDARG */); return 0; }   /* Win11 26100 */
        return ux_sys_metric(iSizeID);
    }
}

static WINAPI TT_NOSP HRESULT tt_GetThemeSysString(HANDLE hTheme, int iStringID, LPWSTR pszStringBuff, int cchMaxStringChars)
{
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!pszStringBuff || cchMaxStringChars <= 0) return UX_E_INVALIDARG;
    static const WCHAR css[] = { 'N','o','r','m','a','l','C','o','l','o','r',0 };
    if (iStringID == 1401 /* TMT_CSSNAME */ || iStringID == 1402 /* TMT_XMLNAME */) {
        size_t write_cch = 12 < (size_t)cchMaxStringChars ? 12 : (size_t)cchMaxStringChars;
        if (!tt_mem_writable(pszStringBuff, write_cch * sizeof(WCHAR))) return UX_E_POINTER;
        return ux_copy_wstr(pszStringBuff, cchMaxStringChars, css) ? UX_S_OK : (HRESULT)0x8007007A;
    }
    if (!tt_mem_writable(pszStringBuff, sizeof(WCHAR))) return UX_E_POINTER;
    pszStringBuff[0] = 0;
    return UX_E_PROP_NOT_FOUND;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeTextMetrics(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, void *ptm)
{
    (void)iPartId; (void)iStateId;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!ptm || !tt_mem_writable(ptm, 60)) return UX_E_POINTER;
    typedef BOOL (WINAPI *gtm_t)(HDC, void *);
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    static void *s1, *s2, *s3;
    auto pGtm = ux_fn<gtm_t>(&s1, "gdi32", "GetTextMetricsW");
    auto pGdc = ux_fn<gdc_t>(&s2, "user32", "GetDC");
    auto pRdc = ux_fn<rdc_t>(&s3, "user32", "ReleaseDC");
    HDC use_dc = hdc;
    bool owned = false;
    if (!use_dc && pGdc) { use_dc = pGdc(nullptr); owned = (use_dc != nullptr); }
    BOOL ok = (use_dc && pGtm) ? pGtm(use_dc, ptm) : FALSE;
    if (owned && pRdc) pRdc(nullptr, use_dc);
    return ok ? UX_S_OK : (HRESULT)0x80004005;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeTransitionDuration(HANDLE hTheme, int iPartId, int iStateIdFrom, int iStateIdTo, int iPropId, DWORD *pdwDuration)
{
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    if (!pdwDuration || !tt_mem_writable(pdwDuration, sizeof(DWORD))) return UX_E_INVALIDARG;
    if (iStateIdFrom <= 0 || iStateIdTo <= 0) return UX_E_INVALIDARG;
    *pdwDuration = 0;
    INTLIST_ list;
    list.iValueCount = 0;
    HRESULT hr = tt_GetThemeIntList(hTheme, iPartId, 0, iPropId, &list);
    if (hr != UX_S_OK) return hr;
    int states = list.iValueCount > 0 ? list.iValues[0] : 0;
    if (states <= 0 || iStateIdFrom > states || iStateIdTo > states || 1 + states * states > list.iValueCount)
        return UX_E_INVALIDARG;
    *pdwDuration = (DWORD)list.iValues[1 + states * (iStateIdFrom - 1) + (iStateIdTo - 1)];
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_HitTestThemeBackground(HANDLE hTheme, HDC hdc, int iPartId, int iStateId, DWORD dwOptions, const RECT *pRect, HANDLE hrgn, POINT ptTest, WORD *pwHitTestCode)
{
    (void)hdc; (void)iPartId; (void)iStateId;
    if (!ux_valid_theme(hTheme)) return UX_E_HANDLE;
    RECT rc;
    if (!pRect || !pwHitTestCode || !ux_peek_copy(&rc, pRect, sizeof(RECT)) || !tt_mem_writable(pwHitTestCode, sizeof(WORD)))
        return UX_E_POINTER;
    if (hrgn) {
        typedef BOOL (WINAPI *pir_t)(HANDLE, int, int);
        static void *slot_;
        auto pPir = ux_fn<pir_t>(&slot_, "gdi32", "PtInRegion");
        if (pPir && !pPir(hrgn, ptTest.x, ptTest.y)) {
            *pwHitTestCode = 0 /* HTNOWHERE */;
            return UX_S_OK;
        }
    }
    if (ptTest.x < rc.left || ptTest.x >= rc.right || ptTest.y < rc.top || ptTest.y >= rc.bottom) {
        *pwHitTestCode = 0 /* HTNOWHERE */;
        return UX_S_OK;
    }
    WORD code = 1 /* HTCLIENT */;
    if (dwOptions & 0x00F0u /* HTTB_RESIZINGBORDER */) {
        int b = 4;
        bool l = (dwOptions & 0x0010u) && ptTest.x < rc.left + b;
        bool r = (dwOptions & 0x0040u) && ptTest.x >= rc.right - b;
        bool t = (dwOptions & 0x0020u) && ptTest.y < rc.top + b;
        bool bm = (dwOptions & 0x0080u) && ptTest.y >= rc.bottom - b;
        if (t && l) code = 13 /* HTTOPLEFT */;
        else if (t && r) code = 14 /* HTTOPRIGHT */;
        else if (bm && l) code = 16 /* HTBOTTOMLEFT */;
        else if (bm && r) code = 17 /* HTBOTTOMRIGHT */;
        else if (l) code = 10 /* HTLEFT */;
        else if (r) code = 11 /* HTRIGHT */;
        else if (t) code = 12 /* HTTOP */;
        else if (bm) code = 15 /* HTBOTTOM */;
    }
    if (code == 1 && (dwOptions & 0x0004u /* HTTB_CAPTION */)) {
        code = 2 /* HTCAPTION */;
    }
    *pwHitTestCode = code;
    return UX_S_OK;
}

static __attribute__((noinline)) BOOL ux_is_dlg_tex_slow(HWND hwnd)
{
    if (!tt_window_get(hwnd)) {
        if (tt_xwin_owner(hwnd, NULL)) return FALSE;
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return FALSE;
    }
    return tt_ux_is_dialog_texture_enabled(hwnd);
}

static WINAPI TT_NOSP BOOL tt_IsThemeDialogTextureEnabled(HWND hwnd)
{
    if (!hwnd) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return FALSE;
    }
    return ux_is_dlg_tex_slow(hwnd);
}

static WINAPI TT_NOSP BOOL tt_IsThemePartDefined(HANDLE hTheme, int iPartId, int iStateId)
{
    int cls = ux_theme_class_ms(hTheme);
    if (!cls) {
        tt_set_last_error(0x80070006u /* E_HANDLE */);
        return FALSE;
    }
    tt_set_last_error(0);
    return (iStateId == 0 && iPartId > 0 && iPartId <= ux_max_part(cls)) ? TRUE : FALSE;
}

static WINAPI HRESULT tt_SetWindowThemeAttribute(HWND hwnd, DWORD eAttribute, void *pvAttribute, DWORD cbAttribute)
{
    if (eAttribute != 1 /* WTA_NONCLIENT */) return UX_E_INVALIDARG;
    if (!pvAttribute || cbAttribute != sizeof(WTA_OPTIONS_) || !tt_mem_readable(pvAttribute, sizeof(WTA_OPTIONS_)))
        return UX_E_INVALIDARG;
    if (!hwnd) return UX_S_OK; /* Win11 26100 (S142-RP-02): NULL HWND is a no-op returning S_OK */
    if (!tt_window_get(hwnd)) return UX_E_BAD_HWND;
    const WTA_OPTIONS_ *opt = (const WTA_OPTIONS_ *)pvAttribute;
    tt::ScopedLock l(g_ux_ext_lock);
    DWORD &cur = g_wta_nc_flags[hwnd];
    cur = (cur & ~opt->dwMask) | (opt->dwFlags & opt->dwMask);
    __atomic_store_n(&g_wta_nc_live, 1u, __ATOMIC_RELEASE);
    return UX_S_OK;
}

static WINAPI DWORD tt_GetImmersiveColorFromColorSetEx(UINT dwImmersiveColorSet, UINT dwImmersiveColorType, BOOL bIgnoreHighContrast, UINT dwHighContrastCacheMode)
{
    (void)dwImmersiveColorSet; (void)bIgnoreHighContrast; (void)dwHighContrastCacheMode;
    /* Returns ABGR (0xAABBGGRR) matching Windows 10 default light/accent immersive palette */
    switch (dwImmersiveColorType) {
    case 0:  return 0xFF000000u; /* ApplicationBackground / black */
    case 1:  return 0xFFFFFFFFu; /* ApplicationText / white */
    case 5:  return 0xFFD77800u; /* SystemAccent (RGB 0x00, 0x78, 0xD7) */
    default: return 0xFFD77800u;
    }
}

static DWORD g_immersive_color_set = 0;
static int32_t g_immersive_color_set_loaded = 0;

static WINAPI TT_NOSP DWORD tt_GetImmersiveUserColorSetPreference(BOOL bForceCheckRegistry, BOOL bSkipCheckOnFail)
{
    if (!bForceCheckRegistry && __atomic_load_n(&g_immersive_color_set_loaded, __ATOMIC_ACQUIRE))
        return __atomic_load_n(&g_immersive_color_set, __ATOMIC_ACQUIRE);
    typedef LONG (WINAPI *rgv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    static void *slot_;
    auto pRgv = ux_fn<rgv_t>(&slot_, "advapi32", "RegGetValueW");
    DWORD val = 0, cb = sizeof(val);
    bool ok = false;
    if (pRgv) {
        LONG r = pRgv((HANDLE)(ULONG_PTR)0x80000001u /* HKEY_CURRENT_USER */,
                      (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent",
                      (const WCHAR *)u"ColorSet_Version3",
                      0x00000010u /* RRF_RT_REG_DWORD */, nullptr, &val, &cb);
        if (r == 0 && cb == sizeof(val)) ok = true;
    }
    if (ok) {
        __atomic_store_n(&g_immersive_color_set, val, __ATOMIC_RELEASE);
        __atomic_store_n(&g_immersive_color_set_loaded, 1, __ATOMIC_RELEASE);
        return val;
    }
    if (bSkipCheckOnFail)
        __atomic_store_n(&g_immersive_color_set_loaded, 1, __ATOMIC_RELEASE);
    return __atomic_load_n(&g_immersive_color_set, __ATOMIC_ACQUIRE);
}

static int32_t g_preferred_app_mode = 0;   /* PreferredAppMode: 0=Default, 1=AllowDark, 2=ForceDark, 3=ForceLight */
static pthread_mutex_t g_dark_hwnd_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, bool> g_dark_hwnds;
static size_t g_dark_hwnds_prune_at = 256;
static uint32_t g_dark_hwnds_live = 0;
static uint32_t g_pan_hwnds_live = 0;

static __attribute__((noinline)) BOOL ux_allow_dark_slow(HWND hWnd, BOOL allow)
{
    if (!tt_window_get(hWnd)) return FALSE;
    pthread_mutex_lock(&g_dark_hwnd_mu);
    /* Win11 26100 (uxtheme ord #133): returns the previous per-window dark-mode-allowed state. */
    auto it = g_dark_hwnds.find(hWnd);
    BOOL prev = (it != g_dark_hwnds.end()) ? TRUE : FALSE;
    if (allow) {
        if (it != g_dark_hwnds.end()) {
            it->second = true;
        } else {
            if (g_dark_hwnds.size() > g_dark_hwnds_prune_at) {
                for (auto pit = g_dark_hwnds.begin(); pit != g_dark_hwnds.end(); )
                    pit = tt_window_get(pit->first) ? std::next(pit) : g_dark_hwnds.erase(pit);
                size_t sz = g_dark_hwnds.size();
                size_t next_at = (sz > SIZE_MAX / 2) ? SIZE_MAX : sz * 2;
                g_dark_hwnds_prune_at = next_at > 256 ? next_at : 256;
            }
            if (tt::try_hash_insert_probe(g_dark_hwnds))
                g_dark_hwnds.emplace(hWnd, true);
        }
    } else {
        g_dark_hwnds.erase(hWnd);
        if (g_dark_hwnds.empty()) g_dark_hwnds_prune_at = 256;
    }
    __atomic_store_n(&g_dark_hwnds_live, g_dark_hwnds.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_dark_hwnd_mu);
    return prev;
}

static WINAPI TT_NOSP BOOL tt_AllowDarkModeForWindow(HWND hWnd, BOOL allow)
{
    if (!hWnd) return FALSE;
    return ux_allow_dark_slow(hWnd, allow);
}

static WINAPI int tt_SetPreferredAppMode(int appMode)
{
    if (appMode >= 0 && appMode < 4)
        return (int)__atomic_exchange_n(&g_preferred_app_mode, (int32_t)appMode, __ATOMIC_ACQ_REL);
    return (int)__atomic_load_n(&g_preferred_app_mode, __ATOMIC_ACQUIRE);
}

static WINAPI TT_NOSP BOOL read_personalize_dark(const char16_t *value_name)
{
    typedef LONG (WINAPI *rgv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    static void *slot_;
    auto pRgv = ux_fn<rgv_t>(&slot_, "advapi32", "RegGetValueW");
    DWORD val = 1, cb = sizeof(val);
    if (pRgv && pRgv((HANDLE)(ULONG_PTR)0x80000001u /* HKEY_CURRENT_USER */,
                     (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                     (const WCHAR *)value_name,
                     0x00000010u /* RRF_RT_REG_DWORD */, nullptr, &val, &cb) == 0 && cb == sizeof(val))
        return val == 0 ? TRUE : FALSE;
    return FALSE;
}

static WINAPI TT_NOSP BOOL tt_ShouldAppsUseDarkMode(void)
{
    int32_t m = __atomic_load_n(&g_preferred_app_mode, __ATOMIC_ACQUIRE);
    if (m == 2) return TRUE;
    if (m == 3) return FALSE;
    return read_personalize_dark(u"AppsUseLightTheme");
}

static WINAPI void tt_FlushMenuThemes(void) {}

static __attribute__((noinline)) BOOL ux_is_dark_allowed_slow(HWND hWnd)
{
    if (!tt_window_get(hWnd)) return FALSE;
    pthread_mutex_lock(&g_dark_hwnd_mu);
    BOOL allowed = g_dark_hwnds.find(hWnd) != g_dark_hwnds.end() ? TRUE : FALSE;
    pthread_mutex_unlock(&g_dark_hwnd_mu);
    return allowed;
}

static WINAPI TT_NOSP BOOL tt_IsDarkModeAllowedForWindow(HWND hWnd)
{
    if (!hWnd || !__atomic_load_n(&g_dark_hwnds_live, __ATOMIC_ACQUIRE)) return FALSE;
    return ux_is_dark_allowed_slow(hWnd);
}

static WINAPI TT_NOSP BOOL tt_ShouldSystemUseDarkMode(void)
{
    return read_personalize_dark(u"SystemUsesLightTheme");
}

static WINAPI BOOL tt_IsDarkModeAllowedForApp(void)
{
    int32_t m = __atomic_load_n(&g_preferred_app_mode, __ATOMIC_ACQUIRE);
    return (m == 1 || m == 2) ? TRUE : FALSE;
}

static const WCHAR k_imm_name0[] = { 'A','p','p','l','i','c','a','t','i','o','n','B','a','c','k','g','r','o','u','n','d',0 };
static const WCHAR k_imm_name1[] = { 'A','p','p','l','i','c','a','t','i','o','n','T','e','x','t',0 };
static const WCHAR k_imm_name2[] = { 'S','y','s','t','e','m','A','c','c','e','n','t',0 };
static const WCHAR *const k_imm_names[] = { k_imm_name0, k_imm_name1, k_imm_name2 };

static WINAPI DWORD tt_uxtheme_ord94_GetImmersiveColorSetCount(void) { return 50u; }
static WINAPI TT_NOSP UINT tt_uxtheme_ord96_GetImmersiveColorTypeFromName(const WCHAR *name)
{
    size_t len = 0;
    if (!name || !ux_peek_wstr_len(name, 256, &len) || len < 9 || len >= 256) return ~0u;
    WCHAR buf[256];
    if (!ux_peek_copy(buf, name, len * sizeof(WCHAR))) return ~0u;
    buf[len] = 0;
    /* Color type names passed here have the "Immersive" prefix (e.g. L"ImmersiveApplicationBackground") */
    static const char pfx[] = "Immersive";
    for (size_t i = 0; i < 9; i++) {
        WCHAR c = buf[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        char pc = pfx[i];
        if (pc >= 'A' && pc <= 'Z') pc += 32;
        if (c != (WCHAR)(unsigned char)pc) return ~0u;
    }
    const WCHAR *tail = buf + 9;
    for (UINT idx = 0; idx < (UINT)(sizeof(k_imm_names) / sizeof(k_imm_names[0])); idx++) {
        const WCHAR *a = tail, *b = k_imm_names[idx];
        while (*a && *b) {
            WCHAR ca = *a++, cb = *b++;
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
            if (ca != cb) { a = nullptr; break; }
        }
        if (a && !*a && !*b) return idx;
    }
    return ~0u;
}
static WINAPI const WCHAR *const *tt_uxtheme_ord100_GetImmersiveColorNamedTypeByIndex(ULONG_PTR index)
{
    constexpr size_t N = sizeof(k_imm_names) / sizeof(k_imm_names[0]);
    if (index >= N) return nullptr;
#ifdef __x86_64__
    return &k_imm_names[index];
#else
    struct GuestImmNames {
        const WCHAR *ptrs[N];
        WCHAR s0[sizeof(k_imm_name0) / sizeof(WCHAR)];
        WCHAR s1[sizeof(k_imm_name1) / sizeof(WCHAR)];
        WCHAR s2[sizeof(k_imm_name2) / sizeof(WCHAR)];
    };
    static GuestImmNames *g_imm_guest = nullptr;
    GuestImmNames *g = __atomic_load_n(&g_imm_guest, __ATOMIC_ACQUIRE);
    if (!g) {
        auto *p = static_cast<GuestImmNames *>(tt_heap_alloc(sizeof(GuestImmNames), false));
        if (!p) return nullptr;
        memcpy(p->s0, k_imm_name0, sizeof(k_imm_name0));
        memcpy(p->s1, k_imm_name1, sizeof(k_imm_name1));
        memcpy(p->s2, k_imm_name2, sizeof(k_imm_name2));
        p->ptrs[0] = p->s0;
        p->ptrs[1] = p->s1;
        p->ptrs[2] = p->s2;
        GuestImmNames *expected = nullptr;
        if (!__atomic_compare_exchange_n(&g_imm_guest, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            tt_heap_free(p);
            g = expected;
        } else {
            g = p;
        }
    }
    return &g->ptrs[index];
#endif
}
/* QueryThemeServices (#1): QTS_AVAILABLE | QTS_RUNNING, visual styles are always on (IsThemeActive); the Win11 26100
 * i386 (WOW64) build reports 0 (live sweep85 oracle) */
static WINAPI DWORD tt_QueryThemeServices(void) { return TT_64 ? 3 : 0; }
/* RefreshImmersiveColorPolicyState (#104): drop the cached color set so the next query reads the settings again */
static WINAPI void tt_RefreshImmersiveColorPolicyState(void) { __atomic_store_n(&g_immersive_color_set_loaded, 0, __ATOMIC_RELEASE); }
#if !TT_64   /* Win11 26100 x64 uxtheme has no ordinal 29 (GetProcAddress fails, live sweep85 oracle) */
/* CheckThemeSignature (#29): S_OK for a visual style file (a PE image with a 2-byte PACKTHEM_VERSION 1 resource,
 * as OpenThemeFile requires); the load error for a file that cannot be loaded, ERROR_BAD_FORMAT otherwise.
 * shortcut: Microsoft's Authenticode signature on the file is not verified; add WinVerifyTrust if a program
 * relies on third-party styles being refused. */
static WINAPI HRESULT tt_CheckThemeSignature(const WCHAR *file)
{
    if (!file || !tt_safe_cwcsnlen(file, 32768, nullptr)) return UX_E_INVALIDARG;
    static void *s_load, *s_find, *s_size, *s_res, *s_free;
    auto load = (HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD))tt_cached_builtin(&s_load, "kernel32", "LoadLibraryExW");
    auto find = (HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *))tt_cached_builtin(&s_find, "kernel32", "FindResourceW");
    auto size = (DWORD (WINAPI *)(HMODULE, HANDLE))tt_cached_builtin(&s_size, "kernel32", "SizeofResource");
    auto res = (HANDLE (WINAPI *)(HMODULE, HANDLE))tt_cached_builtin(&s_res, "kernel32", "LoadResource");
    auto unload = (BOOL (WINAPI *)(HMODULE))tt_cached_builtin(&s_free, "kernel32", "FreeLibrary");
    if (!load || !find || !size || !res || !unload) return E_NOTIMPL;
    HMODULE h = load(file, nullptr, 0x2 /* LOAD_LIBRARY_AS_DATAFILE */);
    if (!h) {
        DWORD e = tt_get_last_error();
        return e ? (HRESULT)(0x80070000u | (e & 0xFFFF)) : UX_E_INVALIDARG;
    }
    HRESULT hr = (HRESULT)0x8007000Bu;   /* HRESULT_FROM_WIN32(ERROR_BAD_FORMAT) */
    HANDLE r = find(h, (const WCHAR *)(ULONG_PTR)1, (const WCHAR *)u"PACKTHEM_VERSION");
    if (r && size(h, r) == 2 && res(h, r)) hr = UX_S_OK;
    unload(h);
    return hr;
}
TT_EXPORTS("uxtheme", uxtheme_ext_x86, { "#29", (void *)tt_CheckThemeSignature })
#endif
static WINAPI DWORD tt_uxtheme_ord_zero(void) { return 0; }
static WINAPI HRESULT tt_uxtheme_ord_stub(void) { return E_NOTIMPL; }
static WINAPI HRESULT tt_uxtheme_ord_stub1(ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_uxtheme_ord_stub3(ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_uxtheme_ord_stub4(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }
static WINAPI HRESULT tt_uxtheme_ord_stub5(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) { return E_NOTIMPL; }

static pthread_mutex_t g_pan_mu = PTHREAD_MUTEX_INITIALIZER;
struct PanState_ { LONG dx; LONG dy; BOOL inertia; };
static std::unordered_map<HWND, PanState_> g_pan_hwnds;
static size_t g_pan_hwnds_prune_at = 256;

extern "C" void tt_uxtheme_ext_window_destroyed(HWND h)
{
    if (!h) return;
    if (__atomic_load_n(&g_wta_nc_live, __ATOMIC_ACQUIRE)) {
        tt::ScopedLock l(g_ux_ext_lock);
        g_wta_nc_flags.erase(h);
        __atomic_store_n(&g_wta_nc_live, g_wta_nc_flags.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&g_dark_hwnds_live, __ATOMIC_ACQUIRE)) {
        tt::ScopedLock l(g_dark_hwnd_mu);
        g_dark_hwnds.erase(h);
        if (g_dark_hwnds.empty()) g_dark_hwnds_prune_at = 256;
        __atomic_store_n(&g_dark_hwnds_live, g_dark_hwnds.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&g_pan_hwnds_live, __ATOMIC_ACQUIRE)) {
        tt::ScopedLock l(g_pan_mu);
        g_pan_hwnds.erase(h);
        if (g_pan_hwnds.empty()) g_pan_hwnds_prune_at = 256;
        __atomic_store_n(&g_pan_hwnds_live, g_pan_hwnds.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    }
}

static __attribute__((noinline)) BOOL ux_begin_pan_slow(HWND hwnd)
{
    if (!tt_window_get(hwnd)) return FALSE;
    pthread_mutex_lock(&g_pan_mu);
    auto it = g_pan_hwnds.find(hwnd);
    if (it != g_pan_hwnds.end()) {
        it->second = { 0, 0, FALSE };
    } else {
        if (g_pan_hwnds.size() > g_pan_hwnds_prune_at) {
            for (auto pit = g_pan_hwnds.begin(); pit != g_pan_hwnds.end(); )
                pit = tt_window_get(pit->first) ? std::next(pit) : g_pan_hwnds.erase(pit);
            size_t sz = g_pan_hwnds.size();
            size_t next_at = (sz > SIZE_MAX / 2) ? SIZE_MAX : sz * 2;
            g_pan_hwnds_prune_at = next_at > 256 ? next_at : 256;
        }
        if (!tt::try_hash_insert_probe(g_pan_hwnds)) {
            pthread_mutex_unlock(&g_pan_mu);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_pan_hwnds.emplace(hwnd, decltype(g_pan_hwnds)::mapped_type{ 0, 0, FALSE });
    }
    __atomic_store_n(&g_pan_hwnds_live, 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_pan_mu);
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_BeginPanningFeedback(HWND hwnd)
{
    if (!hwnd) return FALSE;
    return ux_begin_pan_slow(hwnd);
}

static __attribute__((noinline)) BOOL ux_update_pan_slow(HWND hwnd, LONG lTotalOverpanOffsetX, LONG lTotalOverpanOffsetY, BOOL fInInertia)
{
    if (!tt_window_get(hwnd)) return FALSE;
    pthread_mutex_lock(&g_pan_mu);
    auto it = g_pan_hwnds.find(hwnd);
    if (it == g_pan_hwnds.end()) {
        pthread_mutex_unlock(&g_pan_mu);
        return FALSE;
    }
    it->second = { lTotalOverpanOffsetX, lTotalOverpanOffsetY, fInInertia ? TRUE : FALSE };
    pthread_mutex_unlock(&g_pan_mu);
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_UpdatePanningFeedback(HWND hwnd, LONG lTotalOverpanOffsetX, LONG lTotalOverpanOffsetY, BOOL fInInertia)
{
    if (!hwnd || !__atomic_load_n(&g_pan_hwnds_live, __ATOMIC_ACQUIRE)) return FALSE;
    return ux_update_pan_slow(hwnd, lTotalOverpanOffsetX, lTotalOverpanOffsetY, fInInertia);
}

static __attribute__((noinline)) BOOL ux_end_pan_slow(HWND hwnd)
{
    pthread_mutex_lock(&g_pan_mu);
    size_t erased = g_pan_hwnds.erase(hwnd);
    if (g_pan_hwnds.empty()) g_pan_hwnds_prune_at = 256;
    __atomic_store_n(&g_pan_hwnds_live, g_pan_hwnds.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_pan_mu);
    return erased ? TRUE : FALSE;
}

static WINAPI TT_NOSP BOOL tt_EndPanningFeedback(HWND hwnd, BOOL fAnimateBack)
{
    (void)fAnimateBack;
    if (!hwnd || !__atomic_load_n(&g_pan_hwnds_live, __ATOMIC_ACQUIRE)) return FALSE;
    return ux_end_pan_slow(hwnd);
}

struct dtpb_ex_slot_ {
    HWND w; HDC dc; POINT org; HANDLE clip;
    bool has_r, org_set, bounds_saved, had_prev_bounds;
    UINT prev_bounds;
    RECT prev_bounds_rc;
};
struct dtpb_ex_state_ {
    dtpb_ex_slot_ active[8];
    int depth;
};
static tt::FiberObj<dtpb_ex_state_> g_dtpb_ex_tls;
static WINAPI TT_NOSP void dtpb_ex_restore_ms(void)
{
    dtpb_ex_state_ *st = g_dtpb_ex_tls.peek();
    if (!st || st->depth <= 0) return;
    dtpb_ex_slot_ s = st->active[--st->depth];
    static void *s_sel, *s_org, *s_del, *s_sbr;
    auto sel_clip = ux_fn<int (WINAPI *)(HDC, HANDLE)>(&s_sel, "gdi32", "SelectClipRgn");
    auto set_org = ux_fn<BOOL (WINAPI *)(HDC, int, int, POINT *)>(&s_org, "gdi32", "SetViewportOrgEx");
    auto del_obj = ux_fn<BOOL (WINAPI *)(HANDLE)>(&s_del, "gdi32", "DeleteObject");
    auto set_bounds = ux_fn<UINT (WINAPI *)(HDC, const RECT *, UINT)>(&s_sbr, "gdi32", "SetBoundsRect");
    if (s.bounds_saved && set_bounds) {
        UINT rf = (s.prev_bounds & 4u) ? 4u /* DCB_ENABLE */ : 8u /* DCB_DISABLE */;
        if (s.had_prev_bounds) set_bounds(s.dc, &s.prev_bounds_rc, 1u /* DCB_RESET */ | 2u /* DCB_ACCUMULATE */ | rf);
        else set_bounds(s.dc, nullptr, 1u /* DCB_RESET */ | rf);
    }
    if (s.org_set && set_org) set_org(s.dc, s.org.x, s.org.y, nullptr);
    if (s.has_r && sel_clip) {
        sel_clip(s.dc, s.clip);
        if (s.clip && del_obj) del_obj(s.clip);
    }
}
static void dtpb_ex_restore(void *) { dtpb_ex_restore_ms(); }

static WINAPI TT_NOSP HRESULT tt_DrawThemeParentBackgroundEx(HWND hwnd, HDC hdc, DWORD dwFlags, const RECT *prc)
{
    if (!hwnd || !hdc) return UX_E_HANDLE;
    RECT rc_copy{};
    if (prc && !ux_peek_copy(&rc_copy, prc, sizeof(RECT)))
        return UX_E_POINTER;
    if (dwFlags == 0) {
        static void *s_dtpb;
        auto fn = ux_fn<HRESULT (WINAPI *)(HWND, HDC, const RECT *)>(&s_dtpb, "uxtheme", "DrawThemeParentBackground");
        return fn ? fn(hwnd, hdc, prc) : UX_S_OK;
    }
    static void *s_iw, *s_ga, *s_gdw, *s_gcr, *s_gwr, *s_mwp, *s_sm, *s_fr;
    static void *s_got, *s_crr, *s_gclip, *s_icr, *s_ovo, *s_del;
    auto is_win = ux_fn<BOOL (WINAPI *)(HWND)>(&s_iw, "user32", "IsWindow");
    auto get_anc = ux_fn<HWND (WINAPI *)(HWND, UINT)>(&s_ga, "user32", "GetAncestor");
    auto get_desk = ux_fn<HWND (WINAPI *)(void)>(&s_gdw, "user32", "GetDesktopWindow");
    auto get_cr = ux_fn<BOOL (WINAPI *)(HWND, RECT *)>(&s_gcr, "user32", "GetClientRect");
    auto get_wr = ux_fn<BOOL (WINAPI *)(HWND, RECT *)>(&s_gwr, "user32", "GetWindowRect");
    auto map_pts = ux_fn<int (WINAPI *)(HWND, HWND, POINT *, UINT)>(&s_mwp, "user32", "MapWindowPoints");
    auto send_msg = ux_fn<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>(&s_sm, "user32", "SendMessageW");
    auto fill_rc = ux_fn<int (WINAPI *)(HDC, const RECT *, HANDLE)>(&s_fr, "user32", "FillRect");
    auto get_ot = ux_fn<DWORD (WINAPI *)(HANDLE)>(&s_got, "gdi32", "GetObjectType");
    auto create_rgn = ux_fn<HANDLE (WINAPI *)(int, int, int, int)>(&s_crr, "gdi32", "CreateRectRgn");
    auto get_clip = ux_fn<int (WINAPI *)(HDC, HANDLE)>(&s_gclip, "gdi32", "GetClipRgn");
    auto isect_clip = ux_fn<int (WINAPI *)(HDC, int, int, int, int)>(&s_icr, "gdi32", "IntersectClipRect");
    auto off_org = ux_fn<BOOL (WINAPI *)(HDC, int, int, POINT *)>(&s_ovo, "gdi32", "OffsetViewportOrgEx");
    auto del_obj = ux_fn<BOOL (WINAPI *)(HANDLE)>(&s_del, "gdi32", "DeleteObject");
    if (is_win && !is_win(hwnd)) return UX_E_HANDLE;
    if (get_ot && !get_ot(hdc)) return UX_E_HANDLE;
    HWND parent = get_anc ? get_anc(hwnd, 1 /* GA_PARENT */) : nullptr;
    if (!parent || (get_desk && parent == get_desk())) return UX_S_OK;

    constexpr DWORD DTPB_WINDOWDC_ = 1u;
    constexpr DWORD DTPB_USECTLCOLORSTATIC_ = 2u;
    constexpr DWORD DTPB_USEERASEBKGND_ = 4u;

    if (dwFlags & DTPB_USECTLCOLORSTATIC_) {
        HANDLE hbr = send_msg ? (HANDLE)(uintptr_t)send_msg(parent, 0x0138u /* WM_CTLCOLORSTATIC */, (WPARAM)hdc, (LPARAM)hwnd) : nullptr;
        if (!hbr) return S_FALSE;
        RECT fill = rc_copy;
        if (!prc) {
            if (dwFlags & DTPB_WINDOWDC_) {
                if (get_wr && get_wr(hwnd, &fill)) { fill.right -= fill.left; fill.bottom -= fill.top; fill.left = fill.top = 0; }
            } else if (get_cr) {
                get_cr(hwnd, &fill);
            }
        }
        if (fill_rc) fill_rc(hdc, &fill, hbr);
        return UX_S_OK;
    }

    tt_undo_left();
    dtpb_ex_state_ *st = g_dtpb_ex_tls.get();
    if (!st) return (HRESULT)0x8007000E; /* E_OUTOFMEMORY */
    for (int i = 0; i < st->depth; i++) if (st->active[i].w == hwnd) return UX_S_OK;
    if (st->depth >= (int)(sizeof(st->active) / sizeof(st->active[0]))) return UX_S_OK;
    dtpb_ex_slot_ &slot = st->active[st->depth];
    slot = { hwnd, hdc, {}, nullptr, prc != nullptr, false, false, false, 0, {} };
    tt::UnwindUndo on_unwind(nullptr, dtpb_ex_restore);
    st->depth++;

    RECT rt{};
    if (prc && create_rgn && get_clip && isect_clip) {
        slot.clip = create_rgn(0, 0, 1, 1);
        if (slot.clip && get_clip(hdc, slot.clip) != 1) {
            if (del_obj) del_obj(slot.clip);
            slot.clip = nullptr;
        }
        isect_clip(hdc, rc_copy.left, rc_copy.top, rc_copy.right, rc_copy.bottom);
    }
    if (dwFlags & DTPB_WINDOWDC_) {
        if (get_wr && map_pts && get_wr(hwnd, &rt)) {
            map_pts(nullptr, parent, (POINT *)&rt, 2);
        }
    } else {
        if (prc) rt = rc_copy;
        else if (get_cr) get_cr(hwnd, &rt);
        if (map_pts) map_pts(hwnd, parent, (POINT *)&rt, 2);
    }
    int ox = (dwFlags & DTPB_WINDOWDC_) ? -rt.left : (-rt.left + (prc ? rc_copy.left : 0));
    int oy = (dwFlags & DTPB_WINDOWDC_) ? -rt.top : (-rt.top + (prc ? rc_copy.top : 0));
    if (off_org) {
        off_org(hdc, ox, oy, &slot.org);
        slot.org_set = true;
    }

    HRESULT hr = UX_S_OK;
    if (dwFlags & DTPB_USEERASEBKGND_) {
        static void *s_sbr, *s_gbr;
        auto set_bounds = ux_fn<UINT (WINAPI *)(HDC, const RECT *, UINT)>(&s_sbr, "gdi32", "SetBoundsRect");
        auto get_bounds = ux_fn<UINT (WINAPI *)(HDC, RECT *, UINT)>(&s_gbr, "gdi32", "GetBoundsRect");
        bool bounds_saved = false;
        if (set_bounds && get_bounds) {
            UINT st_b = get_bounds(hdc, &slot.prev_bounds_rc, 0);
            slot.prev_bounds = set_bounds(hdc, nullptr, 1u /* DCB_RESET */ | 4u /* DCB_ENABLE */);
            slot.had_prev_bounds = (st_b == 3u /* DCB_SET */);
            bounds_saved = (st_b != 0 && slot.prev_bounds != 0);
            slot.bounds_saved = bounds_saved;
        }
        LRESULT r = send_msg ? send_msg(parent, 0x0014u /* WM_ERASEBKGND */, (WPARAM)hdc, 0) : 0;
        bool painted = (r != 0);
        if (bounds_saved && get_bounds) {
            RECT erased_rc{};
            UINT cur = get_bounds(hdc, &erased_rc, 1u /* DCB_RESET */);
            painted = painted && (cur == 3u /* DCB_SET */);
        }
        hr = painted ? UX_S_OK : S_FALSE;
    } else if (send_msg) {
        send_msg(parent, 0x0014u /* WM_ERASEBKGND */, (WPARAM)hdc, 0);
        send_msg(parent, 0x0318u /* WM_PRINTCLIENT */, (WPARAM)hdc, 4 /* PRF_CLIENT */);
    }
    on_unwind.back();
    on_unwind.end();
    dtpb_ex_restore_ms();
    return hr;
}

struct TA_TIMINGFUNCTION_ux_ { DWORD eTimingFunctionType; };
struct TA_CUBIC_BEZIER_ux_ {
    TA_TIMINGFUNCTION_ux_ header;
    float rX0, rY0, rX1, rY1;
};
static_assert(sizeof(TA_CUBIC_BEZIER_ux_) == 20);

struct TA_TRANSFORM_ux_ {
    DWORD eTransformType;
    DWORD dwTimingFunctionId;
    DWORD dwStartTime;
    DWORD dwDurationTime;
    DWORD eFlags;
};
struct TA_TRANSFORM_OPACITY_ux_ {
    TA_TRANSFORM_ux_ header;
    float rOpacity;
    float rInitialOpacity;
};
static_assert(sizeof(TA_TRANSFORM_ux_) == 20);
static_assert(sizeof(TA_TRANSFORM_OPACITY_ux_) == 28);

static WINAPI TT_NOSP HRESULT tt_GetThemeAnimationProperty(HANDLE hTheme, int iStoryboardId, int iTargetId, int eProperty,
                                                   void *pvProperty, DWORD cbSize, DWORD *pcbSizeOut)
{
    int cls = ux_theme_class_ms(hTheme);
    if (cls == UXC_NONE) return UX_E_INVALIDARG;
    if (pcbSizeOut) {
        if (!tt_mem_writable(pcbSizeOut, sizeof(DWORD))) return UX_E_POINTER;
        *pcbSizeOut = 0;
    }
    if (cbSize && (!pvProperty || !tt_mem_writable(pvProperty, cbSize))) return UX_E_POINTER;
    if (eProperty < 0 || eProperty > 8)
        return UX_E_PROP_NOT_FOUND;
    /* Win11 26100 reports the 4-byte property size before failing lookup on classes without animation tables (e.g. BUTTON). */
    if (pcbSizeOut) *pcbSizeOut = 4u;
    if (cls != UXC_GENERIC || iStoryboardId <= 0 || iTargetId <= 0)
        return UX_E_PROP_NOT_FOUND;
    DWORD val_u32 = 0;
    float val_f32 = 0.0f;
    bool is_float = false;
    switch (eProperty) {
    case 0 /* TAP_FLAGS */:               val_u32 = 0; break;
    case 1 /* TAP_TRANSFORMCOUNT */:      val_u32 = 1; break;
    case 2 /* TAP_STAGGERDELAY */:        val_u32 = 0; break;
    case 3 /* TAP_STAGGERDELAYCAP */:     val_u32 = 0; break;
    case 4 /* TAP_STAGGERDELAYFACTOR */:  val_f32 = 1.0f; is_float = true; break;
    case 5 /* TAP_ZORDER */:              val_u32 = 0; break;
    case 6 /* TAP_BACKGROUNDPARTID */:    val_u32 = 0; break;
    case 7 /* TAP_TUNINGLEVEL */:         val_u32 = 0; break;
    case 8 /* TAP_PERSPECTIVE */:         val_f32 = 0.0f; is_float = true; break;
    default: return UX_E_PROP_NOT_FOUND;
    }
    if (!pvProperty || cbSize < 4u)
        return pcbSizeOut ? (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */ : UX_E_INVALIDARG;
    if (is_float) memcpy(pvProperty, &val_f32, 4u);
    else memcpy(pvProperty, &val_u32, 4u);
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeAnimationTransform(HANDLE hTheme, int iStoryboardId, int iTargetId,
                                                    DWORD dwTransformIndex, void *pTransform, DWORD cbSize,
                                                    DWORD *pcbSizeOut)
{
    int cls = ux_theme_class_ms(hTheme);
    if (cls == UXC_NONE) return UX_E_INVALIDARG;
    if (pcbSizeOut) {
        if (!tt_mem_writable(pcbSizeOut, sizeof(DWORD))) return UX_E_POINTER;
        *pcbSizeOut = 0;
    }
    if (cbSize && (!pTransform || !tt_mem_writable(pTransform, cbSize))) return UX_E_POINTER;
    if (cls != UXC_GENERIC || iStoryboardId <= 0 || iTargetId <= 0 || dwTransformIndex > 0u)
        return UX_E_PROP_NOT_FOUND;
    TA_TRANSFORM_OPACITY_ux_ tr{};
    tr.header.eTransformType = 2u /* TATT_OPACITY */;
    tr.header.dwTimingFunctionId = 2u;
    tr.header.dwStartTime = 0u;
    tr.header.dwDurationTime = 167u; /* standard Win11 Fluent fast fade duration (ms) */
    tr.header.eFlags = 2u /* TAF_HASINITIALVALUES */;
    tr.rOpacity = 1.0f;
    tr.rInitialOpacity = 0.0f;
    if (pcbSizeOut) *pcbSizeOut = (DWORD)sizeof(tr);
    if (!pTransform || cbSize < (DWORD)sizeof(tr))
        return pcbSizeOut ? (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */ : UX_E_INVALIDARG;
    memcpy(pTransform, &tr, sizeof(tr));
    return UX_S_OK;
}

static WINAPI TT_NOSP HRESULT tt_GetThemeTimingFunction(HANDLE hTheme, int iTimingFunctionId, void *pTimingFunction,
                                                DWORD cbSize, DWORD *pcbSizeOut)
{
    int cls = ux_theme_class_ms(hTheme);
    if (cls == UXC_NONE) return UX_E_INVALIDARG;
    if (pcbSizeOut) {
        if (!tt_mem_writable(pcbSizeOut, sizeof(DWORD))) return UX_E_POINTER;
        *pcbSizeOut = 0;
    }
    if (cbSize && (!pTimingFunction || !tt_mem_writable(pTimingFunction, cbSize))) return UX_E_POINTER;
    if (cls != UXC_GENERIC || iTimingFunctionId <= 0 || iTimingFunctionId > 32)
        return UX_E_PROP_NOT_FOUND;
    TA_CUBIC_BEZIER_ux_ cb{};
    cb.header.eTimingFunctionType = 1u /* TTFT_CUBIC_BEZIER */;
    switch (iTimingFunctionId) {
    case 1:  cb.rX0 = 0.0f;  cb.rY0 = 0.0f; cb.rX1 = 1.0f;  cb.rY1 = 1.0f; break; /* linear */
    case 2:  cb.rX0 = 0.1f;  cb.rY0 = 0.9f; cb.rX1 = 0.2f;  cb.rY1 = 1.0f; break; /* Fluent decelerate */
    case 3:  cb.rX0 = 0.42f; cb.rY0 = 0.0f; cb.rX1 = 0.58f; cb.rY1 = 1.0f; break; /* ease-in-out */
    case 4:  cb.rX0 = 0.7f;  cb.rY0 = 0.0f; cb.rX1 = 1.0f;  cb.rY1 = 0.5f; break; /* accelerate */
    default: cb.rX0 = 0.1f;  cb.rY0 = 0.9f; cb.rX1 = 0.2f;  cb.rY1 = 1.0f; break; /* Fluent default */
    }
    if (pcbSizeOut) *pcbSizeOut = (DWORD)sizeof(cb);
    if (!pTimingFunction || cbSize < (DWORD)sizeof(cb))
        return pcbSizeOut ? (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */ : UX_E_INVALIDARG;
    memcpy(pTimingFunction, &cb, sizeof(cb));
    return UX_S_OK;
}

struct IMMERSIVE_COLOR_PREFERENCE_ {
    DWORD dwColorSetIndex;
    DWORD crStartColor;
    DWORD crAccentColor;
};

static WINAPI TT_NOSP HRESULT tt_GetUserColorPreference(IMMERSIVE_COLOR_PREFERENCE_ *pcpPreference, BOOL fForceReload)
{
    if (!pcpPreference) return E_INVALIDARG;
    if (!tt_mem_writable(pcpPreference, sizeof(*pcpPreference))) return E_POINTER;
    IMMERSIVE_COLOR_PREFERENCE_ pref{};
    pref.dwColorSetIndex = tt_GetImmersiveUserColorSetPreference(fForceReload, FALSE);
    pref.crStartColor = 0x00D77800u;  /* Windows default blue accent */
    pref.crAccentColor = 0x00D77800u;
    if (!ux_poke_copy(pcpPreference, &pref, sizeof(pref))) return E_POINTER;
    return S_OK;
}

static WINAPI TT_NOSP DWORD tt_GetColorFromPreference(const IMMERSIVE_COLOR_PREFERENCE_ *pcpPreference, int colorType,
                                              BOOL fNoHighContrast, int mode)
{
    IMMERSIVE_COLOR_PREFERENCE_ pref{};
    if (!pcpPreference || !ux_peek_copy(&pref, pcpPreference, sizeof(pref))) return 0;
    return tt_GetImmersiveColorFromColorSetEx(pref.dwColorSetIndex, (DWORD)colorType,
                                              fNoHighContrast, (DWORD)mode);
}

static WINAPI BOOL tt_ThemeInitApiHook(DWORD dwCmd, void *pvArg)
{
    (void)pvArg;
    return (dwCmd == 0 || dwCmd == 1) ? TRUE : FALSE;
}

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

static WINAPI HRESULT tt_DllGetActivationFactory(void *activatableClassId, void **factory)
{
    (void)activatableClassId;
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    return (HRESULT)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

TT_EXPORTS("uxtheme", uxtheme_ext,
    TT_X(DrawThemeEdge),
    TT_X(DrawThemeIcon),
    TT_X(EnableTheming),
    TT_X(GetThemeAppProperties),
    TT_X(GetThemeBackgroundExtent),
    TT_X(GetThemeBackgroundRegion),
    TT_X(GetThemeBitmap),
    TT_X(GetThemeBool),
    TT_X(GetThemeDocumentationProperty),
    TT_X(GetThemeEnumValue),
    TT_X(GetThemeFilename),
    TT_X(GetThemeFont),
    TT_X(GetThemeInt),
    TT_X(GetThemeIntList),
    TT_X(GetThemeMargins),
    TT_X(GetThemeMetric),
    TT_X(GetThemePosition),
    TT_X(GetThemePropertyOrigin),
    TT_X(GetThemeRect),
    TT_X(GetThemeStream),
    TT_X(GetThemeString),
    TT_X(GetThemeSysBool),
    TT_X(GetThemeSysColorBrush),
    TT_X(GetThemeSysFont),
    TT_X(GetThemeSysInt),
    TT_X(GetThemeSysSize),
    TT_X(GetThemeSysString),
    TT_X(GetThemeTextMetrics),
    TT_X(GetThemeTransitionDuration),
    TT_X(HitTestThemeBackground),
    TT_X(IsThemeDialogTextureEnabled),
    TT_X(IsThemePartDefined),
    TT_X(SetThemeAppProperties),
    TT_X(SetWindowThemeAttribute),
    TT_X(GetImmersiveColorFromColorSetEx),
    { "#95", (void *)tt_GetImmersiveColorFromColorSetEx },
    TT_X(GetImmersiveUserColorSetPreference),
    { "#98", (void *)tt_GetImmersiveUserColorSetPreference },
    /* Windows has no names for these numbers */
    { "#132", (void *)tt_ShouldAppsUseDarkMode },
    { "#133", (void *)tt_AllowDarkModeForWindow },
    { "#135", (void *)tt_SetPreferredAppMode },
    { "#136", (void *)tt_FlushMenuThemes },
    { "#137", (void *)tt_IsDarkModeAllowedForWindow },
    { "#138", (void *)tt_ShouldSystemUseDarkMode },
    { "#139", (void *)tt_IsDarkModeAllowedForApp },
    { "#1", (void *)tt_QueryThemeServices },
    { "#104", (void *)tt_RefreshImmersiveColorPolicyState },
    TT_X(BeginPanningFeedback),
    TT_X(UpdatePanningFeedback),
    TT_X(EndPanningFeedback), { "#134", (void *)tt_EndPanningFeedback },
    TT_X(DrawThemeParentBackgroundEx),
    TT_X(GetThemeAnimationProperty),
    TT_X(GetThemeAnimationTransform),
    TT_X(GetThemeTimingFunction),
    TT_X(GetUserColorPreference),
    TT_X(GetColorFromPreference),
    TT_X(ThemeInitApiHook),
    TT_X(DllCanUnloadNow),
    TT_X(DllGetClassObject),
    TT_X(DllGetActivationFactory),
    { "#2", (void *)tt_uxtheme_ord_stub5 }, { "#3", (void *)tt_uxtheme_ord_stub1 },
    { "#4", (void *)tt_uxtheme_ord_stub3 }, { "#7", (void *)tt_uxtheme_ord_stub5 }, { "#8", (void *)tt_uxtheme_ord_stub3 },
    { "#9", (void *)tt_uxtheme_ord_stub4 }, { "#10", (void *)tt_uxtheme_ord_stub4 }, { "#11", (void *)tt_uxtheme_ord_stub4 },
    { "#13", (void *)tt_uxtheme_ord_stub }, { "#14", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#15", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) },
    { "#16", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) }, { "#17", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#18", (void *)tt_uxtheme_ord_stub },
    { "#19", (void *)tt_uxtheme_ord_stub }, { "#20", (void *)tt_uxtheme_ord_stub }, { "#21", (void *)tt_uxtheme_ord_stub },
    { "#22", (void *)tt_uxtheme_ord_stub }, { "#23", (void *)tt_uxtheme_ord_stub }, { "#24", (void *)tt_uxtheme_ord_zero },
    { "#25", (void *)tt_uxtheme_ord_stub }, { "#26", (void *)tt_uxtheme_ord_stub }, { "#27", (void *)tt_uxtheme_ord_stub },
    { "#28", (void *)tt_uxtheme_ord_stub }, { "#30", (void *)tt_uxtheme_ord_stub },
    { "#31", (void *)tt_uxtheme_ord_stub }, { "#32", (void *)tt_uxtheme_ord_stub }, { "#33", (void *)tt_uxtheme_ord_stub },
    { "#34", (void *)tt_uxtheme_ord_zero }, { "#35", (void *)tt_uxtheme_ord_zero }, { "#36", (void *)tt_uxtheme_ord_stub },
    { "#43", (void *)TT_TAKES(tt_uxtheme_ord_zero, 1) }, { "#44", (void *)TT_TAKES(tt_uxtheme_ord_zero, 4) }, { "#45", (void *)TT_TAKES(tt_uxtheme_ord_zero, 4) },
    { "#46", (void *)TT_TAKES(tt_uxtheme_ord_zero, 4) }, { "#48", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#49", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#50", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) },
    { "#60", (void *)TT_TAKES(tt_uxtheme_ord_stub, 3) }, { "#62", (void *)tt_uxtheme_ord_stub }, { "#63", (void *)tt_uxtheme_ord_stub },
    { "#64", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) }, { "#65", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) }, { "#66", (void *)tt_uxtheme_ord_stub },
    { "#67", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#68", (void *)tt_uxtheme_ord_stub }, { "#69", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#72", (void *)TT_TAKES(tt_uxtheme_ord_stub, 8) }, { "#73", (void *)tt_uxtheme_ord_stub }, { "#74", (void *)TT_TAKES(tt_uxtheme_ord_stub, 3) },
    { "#75", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) }, { "#76", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) }, { "#77", (void *)tt_uxtheme_ord_stub },
    { "#78", (void *)tt_uxtheme_ord_stub }, { "#79", (void *)tt_uxtheme_ord_stub }, { "#80", (void *)tt_uxtheme_ord_stub },
    { "#81", (void *)tt_uxtheme_ord_stub }, { "#82", (void *)tt_uxtheme_ord_stub }, { "#83", (void *)tt_uxtheme_ord_stub },
    { "#84", (void *)TT_TAKES(tt_uxtheme_ord_stub, 3) }, { "#85", (void *)TT_TAKES(tt_uxtheme_ord_stub, 6) }, { "#86", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#87", (void *)tt_uxtheme_ord_stub }, { "#88", (void *)tt_uxtheme_ord_stub }, { "#90", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) },
    { "#91", (void *)TT_TAKES(tt_uxtheme_ord_stub, 7) }, { "#92", (void *)TT_TAKES(tt_uxtheme_ord_stub, 15) }, { "#93", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) },
    { "#94", (void *)tt_uxtheme_ord94_GetImmersiveColorSetCount },
    { "#96", (void *)tt_uxtheme_ord96_GetImmersiveColorTypeFromName }, { "#97", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#99", (void *)tt_uxtheme_ord_stub },
    { "#100", (void *)tt_uxtheme_ord100_GetImmersiveColorNamedTypeByIndex }, { "#101", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) }, { "#102", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#105", (void *)tt_uxtheme_ord_stub }, { "#106", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#107", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#108", (void *)TT_TAKES(tt_uxtheme_ord_stub, 3) }, { "#109", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#110", (void *)tt_uxtheme_ord_stub }, { "#111", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#112", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#113", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#115", (void *)tt_uxtheme_ord_stub }, { "#116", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#117", (void *)tt_uxtheme_ord_stub }, { "#118", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#119", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#122", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#123", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) }, { "#124", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#125", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) }, { "#126", (void *)TT_TAKES(tt_uxtheme_ord_stub, 12) }, { "#127", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#128", (void *)tt_uxtheme_ord_stub }, { "#130", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) }, { "#131", (void *)TT_TAKES(tt_uxtheme_ord_stub, 4) },
    { "#140", (void *)TT_TAKES(tt_uxtheme_ord_stub, 3) }, { "#141", (void *)tt_uxtheme_ord_stub }, { "#142", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) },
    { "#143", (void *)tt_uxtheme_ord_stub }, { "#144", (void *)TT_TAKES(tt_uxtheme_ord_stub, 1) }, { "#145", (void *)TT_TAKES(tt_uxtheme_ord_stub, 2) })
