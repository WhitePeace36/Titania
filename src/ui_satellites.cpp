/*
 * UI satellite DLLs (11 exports):
 *   - dciman32 (4 exports): DCIOpenProvider, DCICloseProvider, DCICreatePrimary, DllEntryPoint.
 *   - compstui (4 exports): CommonPropertySheetUIA/W, GetCPSUIUserData, SetCPSUIUserData.
 *   - magnification (2 exports): MagInitialize, MagUninitialize.
 *   - icmui (1 export): SetupColorMatchingW.
 */
#include "titania.h"
#include "ui.h"
#include <map>
#include <mutex>
#include <set>
#include <string.h>
#include <vector>
#include <new>

/* ================================================================== dciman32 (21/21 exports) */

namespace {
constexpr int DCI_OK_ = 0;
constexpr int DCI_FAIL_GENERIC_ = -1;
constexpr int DCI_FAIL_INVALIDSURFACE_ = -3;
constexpr int DCI_FAIL_UNSUPPORTED_ = -4;
constexpr int DCI_ERR_INVALIDRECT_ = -6;

struct DCISURFACEINFO_ {
    DWORD     dwSize;
    DWORD     dwDCICaps;
    DWORD     dwCompression;
    DWORD     dwMask[3];
    DWORD     dwWidth;
    DWORD     dwHeight;
    LONG      lStride;
    DWORD     dwBitCount;
    ULONG_PTR dwOffSurface;
    WORD      wSelSurface;
    WORD      wReserved;
    DWORD     dwReserved1;
    DWORD     dwReserved2;
    DWORD     dwReserved3;
    int       (WINAPI *BeginAccess)(void *, RECT *);
    void      (WINAPI *EndAccess)(void *);
    void      (WINAPI *DestroySurface)(void *);
};
static_assert(sizeof(DCISURFACEINFO_) == (sizeof(void *) == 8 ? 88 : 72));

struct DCIOFFSCREEN_ {
    DCISURFACEINFO_ dciInfo;
    int (WINAPI *Draw)(void *);
    int (WINAPI *SetClipList)(void *, void *);
    int (WINAPI *SetDestination)(void *, RECT *, RECT *);
};
static_assert(sizeof(DCIOFFSCREEN_) == sizeof(DCISURFACEINFO_) + 3 * sizeof(void *));

bool read_dci_surface(void *pdci, DCISURFACEINFO_ &out)
{
    if (!pdci) return false;
    NTSTATUS st = 0;
    if (!tt_probe_read_range(pdci, sizeof(DCISURFACEINFO_), &st)) return false;
    memcpy(&out, pdci, sizeof(out));
    return out.dwSize >= sizeof(DCISURFACEINFO_);
}

bool read_dci_offscreen(void *pdci, DCIOFFSCREEN_ &out)
{
    if (!pdci) return false;
    NTSTATUS st = 0;
    if (!tt_probe_read_range(pdci, sizeof(DCIOFFSCREEN_), &st)) return false;
    memcpy(&out, pdci, sizeof(out));
    return out.dciInfo.dwSize >= sizeof(DCIOFFSCREEN_);
}

struct RGNDATAHEADER_dci_ {
    DWORD dwSize;
    DWORD iType;
    DWORD nCount;
    DWORD nRgnSize;
    RECT  rcBound;
};
static_assert(sizeof(RGNDATAHEADER_dci_) == 32);

struct WinWatchObj {
    HWND hwnd = nullptr;
    bool changed = false;
    void *notify_cb = nullptr;
    LPARAM notify_param = 0;
};

pthread_mutex_t dci_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<HDC> dci_providers;
uint32_t dci_providers_live = 0;
std::set<WinWatchObj *> dci_watches;
} /* anonymous namespace */

extern "C" void tt_dci_dc_erase(HDC hdc)
{
    if (!hdc || !__atomic_load_n(&dci_providers_live, __ATOMIC_ACQUIRE)) return;
    tt::ScopedLock g(dci_mu);
    dci_providers.erase(hdc);
    __atomic_store_n(&dci_providers_live, dci_providers.empty() ? 0u : 1u, __ATOMIC_RELEASE);
}

static HINSTANCE g_dci_hinst = nullptr;

static WINAPI BOOL tt_DllEntryPoint(HINSTANCE hinst, DWORD reason, void *reserved)
{
    if (reason > 3u) return FALSE;
    if (reason == 1u /* DLL_PROCESS_ATTACH */) {
        tt::ScopedLock g(dci_mu);
        g_dci_hinst = hinst;
    } else if (reason == 0u /* DLL_PROCESS_DETACH */ && !reserved) {
        tt::ScopedLock g(dci_mu);
        for (WinWatchObj *w : dci_watches) delete w;
        dci_watches.clear();
    }
    return TRUE;
}

static WINAPI HDC tt_DCIOpenProvider(void)
{
    UI("gdi32", CreateDCA, HDC (WINAPI *)(const char *, const char *, const char *, const void *));
    if (!CreateDCA_) { tt_set_last_error(ERROR_NOT_SUPPORTED); return nullptr; }
    HDC hdc = CreateDCA_("DISPLAY", nullptr, nullptr, nullptr);
    if (hdc) {
        tt::ScopedLock g(dci_mu);
        dci_providers.insert(hdc);
        __atomic_store_n(&dci_providers_live, 1u, __ATOMIC_RELEASE);
    }
    return hdc;
}

static WINAPI void tt_DCICloseProvider(HDC hdc)
{
    if (!hdc) return;
    bool owned = false;
    {
        tt::ScopedLock g(dci_mu);
        owned = dci_providers.erase(hdc) > 0;
        __atomic_store_n(&dci_providers_live, dci_providers.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    }
    if (owned) {
        UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
        if (DeleteDC_) DeleteDC_(hdc);
    }
}

static WINAPI int tt_DCICreatePrimary(HDC hdc, void **lplpSurface)
{
    if (!hdc || !lplpSurface) return DCI_FAIL_GENERIC_;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(lplpSurface, sizeof(void *), &st)) return DCI_FAIL_GENERIC_;
    *lplpSurface = nullptr;
    /* Direct primary framebuffer access is unsupported under composited display (Windows Vista+/DWM) */
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI int tt_DCICreateOffscreen(HDC hdc, DWORD dwCompression, DWORD dwRedMask, DWORD dwGreenMask,
                                        DWORD dwBlueMask, DWORD dwWidth, DWORD dwHeight, DWORD dwDCICaps,
                                        DWORD dwBitCount, void **lplpSurface)
{
    (void)dwCompression; (void)dwRedMask; (void)dwGreenMask; (void)dwBlueMask;
    (void)dwWidth; (void)dwHeight; (void)dwDCICaps; (void)dwBitCount;
    if (!hdc || !lplpSurface) return DCI_FAIL_GENERIC_;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(lplpSurface, sizeof(void *), &st)) return DCI_FAIL_GENERIC_;
    *lplpSurface = nullptr;
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI int tt_DCICreateOverlay(HDC hdc, void *lpOffscreenSurf, void **lplpSurface)
{
    (void)lpOffscreenSurf;
    if (!hdc || !lplpSurface) return DCI_FAIL_GENERIC_;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(lplpSurface, sizeof(void *), &st)) return DCI_FAIL_GENERIC_;
    *lplpSurface = nullptr;
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI int tt_DCIBeginAccess(void *pdci, int x, int y, int dx, int dy)
{
    if (!pdci) return DCI_FAIL_GENERIC_;
    DCISURFACEINFO_ info = {};
    if (!read_dci_surface(pdci, info)) return DCI_FAIL_INVALIDSURFACE_;
    if (dx < 0 || dy < 0) return DCI_ERR_INVALIDRECT_;
    int rx = 0, ry = 0;
    if (__builtin_add_overflow(x, dx, &rx) || __builtin_add_overflow(y, dy, &ry))
        return DCI_ERR_INVALIDRECT_;
    RECT rc = { x, y, rx, ry };
    if (info.BeginAccess) {
        if (!tt_mem_readable((const void *)info.BeginAccess, 1)) return DCI_FAIL_INVALIDSURFACE_;
        tt::AppCall app;
        return info.BeginAccess(pdci, &rc);
    }
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI void tt_DCIEndAccess(void *pdci)
{
    DCISURFACEINFO_ info = {};
    if (!read_dci_surface(pdci, info)) return;
    if (info.EndAccess && tt_mem_readable((const void *)info.EndAccess, 1)) {
        tt::AppCall app;
        info.EndAccess(pdci);
    }
}

static WINAPI void tt_DCIDestroy(void *pdci)
{
    DCISURFACEINFO_ info = {};
    if (!read_dci_surface(pdci, info)) return;
    if (info.DestroySurface && tt_mem_readable((const void *)info.DestroySurface, 1)) {
        tt::AppCall app;
        info.DestroySurface(pdci);
    }
}

static WINAPI int tt_DCIDraw(void *pdci)
{
    if (!pdci) return DCI_FAIL_GENERIC_;
    DCIOFFSCREEN_ off = {};
    if (!read_dci_offscreen(pdci, off)) return DCI_FAIL_INVALIDSURFACE_;
    if (off.Draw) {
        if (!tt_mem_readable((const void *)off.Draw, 1)) return DCI_FAIL_INVALIDSURFACE_;
        tt::AppCall app;
        return off.Draw(pdci);
    }
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI int tt_DCIEnum(HDC hdc, RECT *lprDst, RECT *lprSrc, void *lpFnCallback, void *lpContext)
{
    (void)lprDst; (void)lprSrc; (void)lpFnCallback; (void)lpContext;
    return hdc ? DCI_OK_ : DCI_FAIL_GENERIC_;
}

static WINAPI int tt_DCISetClipList(void *pdci, void *prd)
{
    if (!pdci) return DCI_FAIL_GENERIC_;
    DCIOFFSCREEN_ off = {};
    if (!read_dci_offscreen(pdci, off)) return DCI_FAIL_INVALIDSURFACE_;
    if (off.SetClipList) {
        if (!tt_mem_readable((const void *)off.SetClipList, 1)) return DCI_FAIL_INVALIDSURFACE_;
        tt::AppCall app;
        return off.SetClipList(pdci, prd);
    }
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI int tt_DCISetDestination(void *pdci, RECT *dst, RECT *src)
{
    if (!pdci) return DCI_FAIL_GENERIC_;
    DCIOFFSCREEN_ off = {};
    if (!read_dci_offscreen(pdci, off)) return DCI_FAIL_INVALIDSURFACE_;
    if (off.SetDestination) {
        if (!tt_mem_readable((const void *)off.SetDestination, 1)) return DCI_FAIL_INVALIDSURFACE_;
        tt::AppCall app;
        return off.SetDestination(pdci, dst, src);
    }
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI int tt_DCISetSrcDestClip(void *pdci, RECT *srcrc, RECT *destrc, void *prd)
{
    if (!pdci) return DCI_FAIL_GENERIC_;
    DCIOFFSCREEN_ off = {};
    if (!read_dci_offscreen(pdci, off)) return DCI_FAIL_INVALIDSURFACE_;
    if (off.SetClipList) {
        if (!tt_mem_readable((const void *)off.SetClipList, 1)) return DCI_FAIL_INVALIDSURFACE_;
        int r;
        {
            tt::AppCall app;
            r = off.SetClipList(pdci, prd);
        }
        if (r < 0) return r;
    }
    if (off.SetDestination) {
        if (!tt_mem_readable((const void *)off.SetDestination, 1)) return DCI_FAIL_INVALIDSURFACE_;
        tt::AppCall app;
        return off.SetDestination(pdci, destrc, srcrc);
    }
    return off.SetClipList ? DCI_OK_ : DCI_FAIL_UNSUPPORTED_;
}

static DWORD fill_single_rect_rgndata(const RECT &rc, DWORD size, void *prd)
{
    constexpr DWORD need = sizeof(RGNDATAHEADER_dci_) + sizeof(RECT);
    if (!prd || size == 0) return need;
    if (size < need) return 0;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(prd, need, &st)) return 0;
    RGNDATAHEADER_dci_ hdr = {};
    hdr.dwSize = sizeof(RGNDATAHEADER_dci_);
    hdr.iType = 1 /* RDH_RECTANGLES */;
    hdr.nCount = 1;
    hdr.nRgnSize = sizeof(RECT);
    hdr.rcBound = rc;
    memcpy(prd, &hdr, sizeof(hdr));
    memcpy((BYTE *)prd + sizeof(hdr), &rc, sizeof(RECT));
    return need;
}

static WINAPI DWORD tt_GetWindowRegionData(HWND hwnd, DWORD size, void *prd)
{
    if (!hwnd) return 0;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    UI("user32", GetWindowRect, BOOL (WINAPI *)(HWND, RECT *));
    if (!IsWindow_ || !IsWindow_(hwnd) || !GetWindowRect_) return 0;
    RECT rc = {};
    if (!GetWindowRect_(hwnd, &rc)) return 0;
    return fill_single_rect_rgndata(rc, size, prd);
}

static WINAPI DWORD tt_GetDCRegionData(HDC hdc, DWORD size, void *prd)
{
    if (!hdc) return 0;
    UI("gdi32", GetClipBox, int (WINAPI *)(HDC, RECT *));
    RECT rc = { 0, 0, 0, 0 };
    if (GetClipBox_) {
        int r = GetClipBox_(hdc, &rc);
        if (r == 0 /* ERROR */) return 0;
    }
    return fill_single_rect_rgndata(rc, size, prd);
}

static WINAPI HANDLE tt_WinWatchOpen(HWND hwnd)
{
    if (!hwnd) return nullptr;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    if (!IsWindow_ || !IsWindow_(hwnd)) return nullptr;
    auto *w = new (std::nothrow) WinWatchObj();
    if (!w) return nullptr;
    w->hwnd = hwnd;
    tt::ScopedLock g(dci_mu);
    dci_watches.insert(w);
    return (HANDLE)w;
}

static WINAPI void tt_WinWatchClose(HANDLE hWW)
{
    if (!hWW) return;
    auto *w = (WinWatchObj *)hWW;
    bool owned = false;
    {
        tt::ScopedLock g(dci_mu);
        owned = dci_watches.erase(w) > 0;
    }
    if (owned) delete w;
}

static WINAPI BOOL tt_WinWatchDidStatusChange(HANDLE hWW)
{
    if (!hWW) return FALSE;
    auto *w = (WinWatchObj *)hWW;
    tt::ScopedLock g(dci_mu);
    if (!dci_watches.count(w)) return FALSE;
    BOOL c = w->changed ? TRUE : FALSE;
    w->changed = false;
    return c;
}

static WINAPI UINT tt_WinWatchGetClipList(HANDLE hWW, RECT *prc, UINT size, void *prd)
{
    (void)prc;
    if (!hWW) return 0;
    auto *w = (WinWatchObj *)hWW;
    HWND hwnd = nullptr;
    {
        tt::ScopedLock g(dci_mu);
        if (!dci_watches.count(w)) return 0;
        hwnd = w->hwnd;
    }
    return (UINT)tt_GetWindowRegionData(hwnd, size, prd);
}

static WINAPI BOOL tt_WinWatchNotify(HANDLE hWW, void *NotifyCallback, LPARAM NotifyParam)
{
    if (!hWW) return FALSE;
    auto *w = (WinWatchObj *)hWW;
    tt::ScopedLock g(dci_mu);
    if (!dci_watches.count(w)) return FALSE;
    w->notify_cb = NotifyCallback;
    w->notify_param = NotifyParam;
    return TRUE;
}

/* ================================================================== compstui (4 exports) */

namespace {

constexpr WORD PROPSHEETUI_INFO_VERSION_ = 0x0100;
constexpr WORD PSUIINFO_UNICODE_ = 0x0001;
constexpr WORD PROPSHEETUI_REASON_INIT_ = 0;
constexpr WORD PROPSHEETUI_REASON_GET_INFO_HEADER_ = 1;
constexpr WORD PROPSHEETUI_REASON_DESTROY_ = 2;
constexpr WORD PROPSHEETUI_REASON_SET_RESULT_ = 3;

constexpr LONG CPSUI_CANCEL_ = 0;
constexpr LONG CPSUI_OK_ = 1;
constexpr LONG ERR_CPSUI_INVALID_PDATA_ = -3;

constexpr UINT CPSFUNC_ADD_HPROPSHEETPAGE_ = 0;
constexpr UINT CPSFUNC_ADD_PROPSHEETPAGEW_ = 1;
constexpr UINT CPSFUNC_ADD_PCOMPROPSHEETUIA_ = 2;
constexpr UINT CPSFUNC_ADD_PCOMPROPSHEETUIW_ = 3;
constexpr UINT CPSFUNC_ADD_PFNPROPSHEETUIA_ = 4;
constexpr UINT CPSFUNC_ADD_PFNPROPSHEETUIW_ = 5;
constexpr UINT CPSFUNC_DELETE_HCOMPROPSHEET_ = 6;
constexpr UINT CPSFUNC_SET_HSTARTPAGE_ = 7;
constexpr UINT CPSFUNC_GET_PAGECOUNT_ = 8;
constexpr UINT CPSFUNC_SET_RESULT_ = 9;
constexpr UINT CPSFUNC_GET_HPSUIPAGES_ = 10;
constexpr UINT CPSFUNC_ADD_PROPSHEETPAGEA_ = 15;
constexpr UINT CPSFUNC_INSERT_PSUIPAGEA_ = 16;
constexpr UINT CPSFUNC_INSERT_PSUIPAGEW_ = 17;

struct PROPSHEETUI_INFO_ {
    WORD cbSize;
    WORD Version;
    WORD Flags;
    WORD Reason;
    HANDLE hComPropSheet;
    void *pfnComPropSheet;
    LPARAM lParamInit;
    ULONG_PTR UserData;
    ULONG_PTR Result;
};
struct PROPSHEETUI_INFO_HEADER_ {
    WORD cbSize;
    WORD Flags;
    void *pTitle;
    HWND hWndParent;
    HINSTANCE hInst;
    ULONG_PTR IconID;
};
struct SETRESULT_INFO_ {
    WORD cbSize;
    WORD wReserved;
    HANDLE hSetResult;
    LRESULT Result;
};

typedef LONG (WINAPI *pfn_propsheetui_t)(PROPSHEETUI_INFO_ *, LPARAM);

struct cpsui_ctx {
    std::vector<HANDLE> pages;
    DWORD result = CPSUI_OK_;
    bool result_set = false;
};

WINAPI LONG_PTR cpsui_com_proc(HANDLE hComPropSheet, UINT func, LPARAM lp1, LPARAM lp2)
{
    cpsui_ctx *ctx = (cpsui_ctx *)hComPropSheet;
    if (!ctx) return 0;
    switch (func) {
    case CPSFUNC_ADD_HPROPSHEETPAGE_:
    case CPSFUNC_ADD_PROPSHEETPAGEW_:
    case CPSFUNC_ADD_PROPSHEETPAGEA_:
    case CPSFUNC_ADD_PCOMPROPSHEETUIW_:
    case CPSFUNC_ADD_PCOMPROPSHEETUIA_:
    case CPSFUNC_ADD_PFNPROPSHEETUIW_:
    case CPSFUNC_ADD_PFNPROPSHEETUIA_:
    case CPSFUNC_INSERT_PSUIPAGEA_:
    case CPSFUNC_INSERT_PSUIPAGEW_: {
        HANDLE h = (HANDLE)(ULONG_PTR)(ctx->pages.size() + 1);
        ctx->pages.push_back(h);
        (void)lp1; (void)lp2;
        return (LONG_PTR)h;
    }
    case CPSFUNC_DELETE_HCOMPROPSHEET_:
        return 1;
    case CPSFUNC_SET_HSTARTPAGE_:
        return 1;
    case CPSFUNC_GET_PAGECOUNT_:
        return (LONG_PTR)ctx->pages.size();
    case CPSFUNC_SET_RESULT_:
        ctx->result = (DWORD)lp2;
        ctx->result_set = true;
        return 1;
    case CPSFUNC_GET_HPSUIPAGES_: {
        if (!lp1) return (LONG_PTR)ctx->pages.size();
        if (lp2 <= 0) return 0;
        size_t n = (size_t)lp2 < ctx->pages.size() ? (size_t)lp2 : ctx->pages.size();
        NTSTATUS st = 0;
        if (n && !tt_probe_write_range((void *)lp1, n * sizeof(HANDLE), &st)) return 0;
        if (n) memcpy((void *)lp1, ctx->pages.data(), n * sizeof(HANDLE));
        return (LONG_PTR)n;
    }
    default:
        return 0;
    }
}

LONG common_propsheet_ui_impl(HWND hwnd, void *cb_ptr, LPARAM lparam, DWORD *pResult, bool wide)
{
    if (!cb_ptr) return ERR_CPSUI_INVALID_PDATA_;
    NTSTATUS st = 0;
    if (pResult && !tt_probe_write_range(pResult, sizeof(DWORD), &st)) return ERR_CPSUI_INVALID_PDATA_;

    cpsui_ctx ctx;
    PROPSHEETUI_INFO_ info = {};
    info.cbSize = sizeof(PROPSHEETUI_INFO_);
    info.Version = PROPSHEETUI_INFO_VERSION_;
    info.Flags = wide ? PSUIINFO_UNICODE_ : 0;
    info.hComPropSheet = (HANDLE)&ctx;
    info.pfnComPropSheet = (void *)cpsui_com_proc;
    info.lParamInit = lparam;

    pfn_propsheetui_t cb = (pfn_propsheetui_t)cb_ptr;

    info.Reason = PROPSHEETUI_REASON_INIT_;
    LONG r;
    { tt::AppCall app; r = cb(&info, lparam); }
    if (r <= 0) {
        if (pResult) *pResult = (DWORD)CPSUI_CANCEL_;
        return r < 0 ? r : CPSUI_CANCEL_;
    }

    PROPSHEETUI_INFO_HEADER_ hdr = {};
    hdr.cbSize = sizeof(hdr);
    hdr.hWndParent = hwnd;
    info.Reason = PROPSHEETUI_REASON_GET_INFO_HEADER_;
    { tt::AppCall app; cb(&info, (LPARAM)&hdr); }

    SETRESULT_INFO_ sri = {};
    sri.cbSize = sizeof(sri);
    sri.hSetResult = (HANDLE)&ctx;
    sri.Result = ctx.result_set ? ctx.result : CPSUI_OK_;
    info.Reason = PROPSHEETUI_REASON_SET_RESULT_;
    { tt::AppCall app; cb(&info, (LPARAM)&sri); }

    info.Reason = PROPSHEETUI_REASON_DESTROY_;
    { tt::AppCall app; cb(&info, TRUE); }

    DWORD final_res = ctx.result_set ? ctx.result : (info.Result ? (DWORD)info.Result : (DWORD)CPSUI_OK_);
    if (pResult) *pResult = final_res;
    return (LONG)final_res;
}

const WCHAR CPSUI_PROP_NAME[] = { 'C','P','S','U','I','_','U','s','e','r','D','a','t','a', 0 };

} /* anonymous namespace */

static WINAPI LONG tt_CommonPropertySheetUIW(HWND hwnd, void *cb, LPARAM lp, DWORD *res)
{
    return common_propsheet_ui_impl(hwnd, cb, lp, res, true);
}
static WINAPI LONG tt_CommonPropertySheetUIA(HWND hwnd, void *cb, LPARAM lp, DWORD *res)
{
    return common_propsheet_ui_impl(hwnd, cb, lp, res, false);
}
static WINAPI ULONG_PTR tt_GetCPSUIUserData(HWND hDlg)
{
    if (!hDlg) return 0;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    if (!IsWindow_ || !IsWindow_(hDlg) || !GetPropW_) return 0;
    return (ULONG_PTR)GetPropW_(hDlg, CPSUI_PROP_NAME);
}
static WINAPI BOOL tt_SetCPSUIUserData(HWND hDlg, ULONG_PTR userData)
{
    if (!hDlg) return FALSE;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    UI("user32", SetPropW, BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE));
    if (!IsWindow_ || !IsWindow_(hDlg) || !SetPropW_) return FALSE;
    return SetPropW_(hDlg, CPSUI_PROP_NAME, (HANDLE)userData);
}

/* ================================================================== magnification (21/21 exports) */

namespace {
struct WNDCLASSEXW_mag {
    UINT cbSize, style;
    void *lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName, *lpszClassName;
    HICON hIconSm;
};
struct MAGTRANSFORM_ { float v[3][3]; };
struct MAGCOLOREFFECT_ { float transform[5][5]; };
static_assert(sizeof(MAGTRANSFORM_) == 36);
static_assert(sizeof(MAGCOLOREFFECT_) == 100);

MAGTRANSFORM_ mag_identity_xform()
{
    MAGTRANSFORM_ t = {};
    t.v[0][0] = 1.0f; t.v[1][1] = 1.0f; t.v[2][2] = 1.0f;
    return t;
}
MAGCOLOREFFECT_ mag_identity_color()
{
    MAGCOLOREFFECT_ c = {};
    for (int i = 0; i < 5; i++) c.transform[i][i] = 1.0f;
    return c;
}

struct MagWindowState {
    RECT source = {};
    MAGTRANSFORM_ xform = mag_identity_xform();
    MAGCOLOREFFECT_ color = mag_identity_color();
    DWORD filter_mode = 0;
    std::vector<HWND> filter_hwnds;
    void *scaling_cb = nullptr;
    bool bitmap_smoothing = false;
};

const WCHAR MAG_CLASS[] = { 'M','a','g','n','i','f','i','e','r', 0 };
pthread_mutex_t mag_mu = PTHREAD_MUTEX_INITIALIZER;
int mag_refcount = 0;
std::map<HWND, MagWindowState> mag_windows;
uint32_t mag_windows_live = 0;

extern "C" void tt_ui_satellites_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&mag_windows_live, __ATOMIC_ACQUIRE)) return;
    tt::ScopedLock g(mag_mu);
    mag_windows.erase(h);
    __atomic_store_n(&mag_windows_live, mag_windows.empty() ? 0u : 1u, __ATOMIC_RELEASE);
}
float mag_fs_level = 1.0f;
int mag_fs_xoff = 0, mag_fs_yoff = 0;
MAGCOLOREFFECT_ mag_fs_color = mag_identity_color();
BOOL mag_input_enabled = FALSE;
RECT mag_input_src = {}, mag_input_dst = {};
BOOL mag_show_cursor = TRUE;
BOOL mag_fs_smoothing = FALSE;

bool mag_valid_hwnd(HWND hwnd)
{
    if (!hwnd) return false;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    return IsWindow_ && IsWindow_(hwnd);
}

WINAPI LRESULT mag_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x000F /* WM_PAINT */) {
        tt_ui::painter p(hwnd);
        if (p.dc) {
            RECT rc = {};
            tt_ui::client_rect(hwnd, &rc);
            tt_ui::gdi g(p.dc);
            g.fill(rc, tt_ui::sysbrush(tt_ui::COLOR_WINDOW));
        }
        return 0;
    }
    return tt_ui::defproc(hwnd, msg, wp, lp);
}
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("magnification", wndproc_mag, (void *)mag_wndproc)
} /* anonymous namespace */

static WINAPI BOOL tt_MagInitialize(void)
{
    tt::ScopedLock g(mag_mu);
    if (mag_refcount > 0) { mag_refcount++; return TRUE; }
    UI("user32", RegisterClassExW, WORD (WINAPI *)(const WNDCLASSEXW_mag *));
    if (!RegisterClassExW_) return FALSE;
    WNDCLASSEXW_mag wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = 0x0003 /* CS_HREDRAW | CS_VREDRAW */;
    wc.lpfnWndProc = (void *)mag_wndproc;
    wc.lpszClassName = MAG_CLASS;
    WORD atom = RegisterClassExW_(&wc);
    if (!atom && tt_get_last_error() != ERROR_CLASS_ALREADY_EXISTS) return FALSE;
    mag_refcount = 1;
    return TRUE;
}

static WINAPI BOOL tt_MagUninitialize(void)
{
    tt::ScopedLock g(mag_mu);
    if (mag_refcount <= 0) return FALSE;
    mag_refcount--;
    if (mag_refcount == 0) {
        mag_windows.clear();
        __atomic_store_n(&mag_windows_live, 0u, __ATOMIC_RELEASE);
        UI("user32", UnregisterClassW, BOOL (WINAPI *)(const WCHAR *, HINSTANCE));
        if (UnregisterClassW_) UnregisterClassW_(MAG_CLASS, nullptr);
    }
    return TRUE;
}

static WINAPI BOOL tt_MagSetWindowSource(HWND hwnd, RECT rect)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::ScopedLock g(mag_mu);
    mag_windows[hwnd].source = rect;
    __atomic_store_n(&mag_windows_live, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_MagGetWindowSource(HWND hwnd, RECT *pRect)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    NTSTATUS st = 0;
    if (!pRect || !tt_probe_write_range(pRect, sizeof(RECT), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    auto it = mag_windows.find(hwnd);
    *pRect = (it != mag_windows.end()) ? it->second.source : RECT{ 0, 0, 0, 0 };
    return TRUE;
}

static WINAPI BOOL tt_MagSetWindowTransform(HWND hwnd, MAGTRANSFORM_ *pTransform)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    NTSTATUS st = 0;
    if (!pTransform || !tt_probe_read_range(pTransform, sizeof(MAGTRANSFORM_), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    mag_windows[hwnd].xform = *pTransform;
    __atomic_store_n(&mag_windows_live, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_MagGetWindowTransform(HWND hwnd, MAGTRANSFORM_ *pTransform)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    NTSTATUS st = 0;
    if (!pTransform || !tt_probe_write_range(pTransform, sizeof(MAGTRANSFORM_), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    auto it = mag_windows.find(hwnd);
    *pTransform = (it != mag_windows.end()) ? it->second.xform : mag_identity_xform();
    return TRUE;
}

static WINAPI BOOL tt_MagSetWindowFilterList(HWND hwnd, DWORD dwFilterMode, int count, HWND *pHWND)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (dwFilterMode > 1 || count < 0 || count > 4096) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = 0;
    if (count > 0 && (!pHWND || !tt_probe_read_range(pHWND, (size_t)count * sizeof(HWND), &st))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    auto &ws = mag_windows[hwnd];
    ws.filter_mode = dwFilterMode;
    if (count > 0) ws.filter_hwnds.assign(pHWND, pHWND + count);
    else ws.filter_hwnds.clear();
    __atomic_store_n(&mag_windows_live, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI int tt_MagGetWindowFilterList(HWND hwnd, DWORD *pdwFilterMode, int count, HWND *pHWND)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return -1; }
    if (count < 0 || (count > 0 && !pHWND)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    NTSTATUS st = 0;
    if (pdwFilterMode && !tt_probe_write_range(pdwFilterMode, sizeof(DWORD), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    DWORD mode = 0;
    std::vector<HWND> list;
    {
        tt::ScopedLock g(mag_mu);
        auto it = mag_windows.find(hwnd);
        if (it != mag_windows.end()) {
            mode = it->second.filter_mode;
            list = it->second.filter_hwnds;
        }
    }
    int total = (int)list.size();
    if (pdwFilterMode) *pdwFilterMode = mode;
    if (count == 0) return total;
    int n = count < total ? count : total;
    if (n > 0) {
        if (!tt_probe_write_range(pHWND, (size_t)n * sizeof(HWND), &st)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return -1;
        }
        memcpy(pHWND, list.data(), (size_t)n * sizeof(HWND));
    }
    return n;
}

static WINAPI BOOL tt_MagSetColorEffect(HWND hwnd, MAGCOLOREFFECT_ *pEffect)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    NTSTATUS st = 0;
    MAGCOLOREFFECT_ eff = mag_identity_color();
    if (pEffect) {
        if (!tt_probe_read_range(pEffect, sizeof(MAGCOLOREFFECT_), &st)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        eff = *pEffect;
    }
    tt::ScopedLock g(mag_mu);
    mag_windows[hwnd].color = eff;
    __atomic_store_n(&mag_windows_live, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_MagGetColorEffect(HWND hwnd, MAGCOLOREFFECT_ *pEffect)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    NTSTATUS st = 0;
    if (!pEffect || !tt_probe_write_range(pEffect, sizeof(MAGCOLOREFFECT_), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    auto it = mag_windows.find(hwnd);
    *pEffect = (it != mag_windows.end()) ? it->second.color : mag_identity_color();
    return TRUE;
}

static WINAPI BOOL tt_MagSetImageScalingCallback(HWND hwnd, void *callback)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::ScopedLock g(mag_mu);
    mag_windows[hwnd].scaling_cb = callback;
    __atomic_store_n(&mag_windows_live, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI void *tt_MagGetImageScalingCallback(HWND hwnd)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    tt::ScopedLock g(mag_mu);
    auto it = mag_windows.find(hwnd);
    return (it != mag_windows.end()) ? it->second.scaling_cb : nullptr;
}

static WINAPI BOOL tt_MagSetFullscreenTransform(float magLevel, int xOffset, int yOffset)
{
    if (!(magLevel >= 1.0f && magLevel <= 4096.0f)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    mag_fs_level = magLevel;
    mag_fs_xoff = xOffset;
    mag_fs_yoff = yOffset;
    return TRUE;
}

static WINAPI BOOL tt_MagGetFullscreenTransform(float *pMagLevel, int *pxOffset, int *pyOffset)
{
    NTSTATUS st = 0;
    if (!pMagLevel || !pxOffset || !pyOffset ||
        !tt_probe_write_range(pMagLevel, sizeof(float), &st) ||
        !tt_probe_write_range(pxOffset, sizeof(int), &st) ||
        !tt_probe_write_range(pyOffset, sizeof(int), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    *pMagLevel = mag_fs_level;
    *pxOffset = mag_fs_xoff;
    *pyOffset = mag_fs_yoff;
    return TRUE;
}

static WINAPI BOOL tt_MagSetFullscreenColorEffect(MAGCOLOREFFECT_ *pEffect)
{
    NTSTATUS st = 0;
    MAGCOLOREFFECT_ eff = mag_identity_color();
    if (pEffect) {
        if (!tt_probe_read_range(pEffect, sizeof(MAGCOLOREFFECT_), &st)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        eff = *pEffect;
    }
    tt::ScopedLock g(mag_mu);
    mag_fs_color = eff;
    return TRUE;
}

static WINAPI BOOL tt_MagGetFullscreenColorEffect(MAGCOLOREFFECT_ *pEffect)
{
    NTSTATUS st = 0;
    if (!pEffect || !tt_probe_write_range(pEffect, sizeof(MAGCOLOREFFECT_), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    *pEffect = mag_fs_color;
    return TRUE;
}

static WINAPI BOOL tt_MagSetInputTransform(BOOL fEnabled, const RECT *pRectSource, const RECT *pRectDest)
{
    NTSTATUS st = 0;
    RECT src = {}, dst = {};
    if (fEnabled) {
        if (!pRectSource || !pRectDest ||
            !tt_probe_read_range(pRectSource, sizeof(RECT), &st) ||
            !tt_probe_read_range(pRectDest, sizeof(RECT), &st)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        src = *pRectSource;
        dst = *pRectDest;
    }
    tt::ScopedLock g(mag_mu);
    mag_input_enabled = fEnabled ? TRUE : FALSE;
    mag_input_src = src;
    mag_input_dst = dst;
    return TRUE;
}

static WINAPI BOOL tt_MagGetInputTransform(BOOL *pfEnabled, RECT *pRectSource, RECT *pRectDest)
{
    NTSTATUS st = 0;
    if (!pfEnabled || !pRectSource || !pRectDest ||
        !tt_probe_write_range(pfEnabled, sizeof(BOOL), &st) ||
        !tt_probe_write_range(pRectSource, sizeof(RECT), &st) ||
        !tt_probe_write_range(pRectDest, sizeof(RECT), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock g(mag_mu);
    *pfEnabled = mag_input_enabled;
    *pRectSource = mag_input_src;
    *pRectDest = mag_input_dst;
    return TRUE;
}

static WINAPI BOOL tt_MagShowSystemCursor(BOOL fShowCursor)
{
    tt::ScopedLock g(mag_mu);
    mag_show_cursor = fShowCursor ? TRUE : FALSE;
    return TRUE;
}

static WINAPI BOOL tt_MagSetFullscreenUseBitmapSmoothing(BOOL useSmoothing)
{
    tt::ScopedLock g(mag_mu);
    mag_fs_smoothing = useSmoothing ? TRUE : FALSE;
    return TRUE;
}

static WINAPI BOOL tt_MagSetLensUseBitmapSmoothing(HWND hwnd, BOOL useSmoothing)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::ScopedLock g(mag_mu);
    mag_windows[hwnd].bitmap_smoothing = useSmoothing != FALSE;
    __atomic_store_n(&mag_windows_live, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

/* ================================================================== icmui (1 export) */

namespace {
struct COLORMATCHSETUPW_ {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFlags;
    HWND hwndOwner;
    const WCHAR *pSourceName;
    const WCHAR *pDisplayName;
    const WCHAR *pPrinterName;
    DWORD dwRenderIntent;
    DWORD dwProofingIntent;
    WCHAR *pMonitorProfile;
    DWORD ccMonitorProfile;
    WCHAR *pPrinterProfile;
    DWORD ccPrinterProfile;
    WCHAR *pTargetProfile;
    DWORD ccTargetProfile;
    void *lpfnHook;
    LPARAM lParam;
    void *lpfnApplyCallback;
    LPARAM lParamApplyCallback;
};
static_assert(sizeof(COLORMATCHSETUPW_) == (TT_64 ? 136 : 76), "COLORMATCHSETUPW ABI");
constexpr DWORD COLOR_MATCH_VERSION_ = 0x0200u;
constexpr DWORD CMS_USEAPPLYCALLBACK_ = 0x00000100u;
} /* anonymous namespace */

static WINAPI BOOL tt_SetupColorMatchingW(void *pcms_p)
{
    NTSTATUS st = 0;
    if (!pcms_p || !tt_probe_read_range(pcms_p, sizeof(COLORMATCHSETUPW_), &st) ||
        !tt_probe_write_range(pcms_p, sizeof(COLORMATCHSETUPW_), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    COLORMATCHSETUPW_ *cms = (COLORMATCHSETUPW_ *)pcms_p;
    if (cms->dwSize != sizeof(COLORMATCHSETUPW_) || cms->dwVersion != COLOR_MATCH_VERSION_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static const char16_t srgb[] = u"sRGB Color Space Profile.icm";
    constexpr size_t srgb_len = sizeof(srgb) / sizeof(srgb[0]);
    auto fill_profile = [&](WCHAR *buf, DWORD cch) -> bool {
        if (!buf || !cch) return true;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_probe_write_range(buf, bytes, &st)) return false;
        if (buf[0] == 0 && cch >= srgb_len) memcpy(buf, srgb, sizeof(srgb));
        return true;
    };
    if (!fill_profile(cms->pMonitorProfile, cms->ccMonitorProfile) ||
        !fill_profile(cms->pPrinterProfile, cms->ccPrinterProfile) ||
        !fill_profile(cms->pTargetProfile, cms->ccTargetProfile)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((cms->dwFlags & CMS_USEAPPLYCALLBACK_) && cms->lpfnApplyCallback) {
        typedef BOOL (WINAPI *apply_cb_t)(COLORMATCHSETUPW_ *, LPARAM);
        ((apply_cb_t)cms->lpfnApplyCallback)(cms, cms->lParamApplyCallback);
    }
    return TRUE;
}

/* ================================================================== Export tables (11 exports) */

TT_EXPORTS("dciman32", dciman32_mod,
    TT_X(DCIBeginAccess),
    TT_X(DCICloseProvider),
    TT_X(DCICreateOffscreen),
    TT_X(DCICreateOverlay),
    TT_X(DCICreatePrimary),
    TT_X(DCIDestroy),
    TT_X(DCIDraw),
    TT_X(DCIEndAccess),
    TT_X(DCIEnum),
    TT_X(DCIOpenProvider),
    TT_X(DCISetClipList),
    TT_X(DCISetDestination),
    TT_X(DCISetSrcDestClip),
    TT_X(DllEntryPoint),
    TT_X(GetDCRegionData),
    TT_X(GetWindowRegionData),
    TT_X(WinWatchClose),
    TT_X(WinWatchDidStatusChange),
    TT_X(WinWatchGetClipList),
    TT_X(WinWatchNotify),
    TT_X(WinWatchOpen))

TT_EXPORTS("compstui", compstui_mod,
    TT_X(CommonPropertySheetUIA),
    TT_X(CommonPropertySheetUIW),
    TT_X(GetCPSUIUserData),
    TT_X(SetCPSUIUserData))

TT_EXPORTS("magnification", magnification_mod,
    TT_X(MagGetColorEffect),
    TT_X(MagGetFullscreenColorEffect),
    TT_X(MagGetFullscreenTransform),
    TT_X(MagGetImageScalingCallback),
    TT_X(MagGetInputTransform),
    TT_X(MagGetWindowFilterList),
    TT_X(MagGetWindowSource),
    TT_X(MagGetWindowTransform),
    TT_X(MagInitialize),
    TT_X(MagSetColorEffect),
    TT_X(MagSetFullscreenColorEffect),
    TT_X(MagSetFullscreenTransform),
    TT_X(MagSetFullscreenUseBitmapSmoothing),
    TT_X(MagSetImageScalingCallback),
    TT_X(MagSetInputTransform),
    TT_X(MagSetLensUseBitmapSmoothing),
    TT_X(MagSetWindowFilterList),
    TT_X(MagSetWindowSource),
    TT_X(MagSetWindowTransform),
    TT_X(MagShowSystemCursor),
    TT_X(MagUninitialize))

TT_EXPORTS("icmui", icmui_mod,
    TT_X(SetupColorMatchingW))
