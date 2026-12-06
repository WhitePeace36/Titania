/*
 * UI satellite DLLs (11 exports):
 *   - dciman32 (4 exports): DCIOpenProvider, DCICloseProvider, DCICreatePrimary, DllEntryPoint.
 *   - compstui (4 exports): CommonPropertySheetUIA/W, GetCPSUIUserData, SetCPSUIUserData.
 *   - magnification (2 exports): MagInitialize, MagUninitialize.
 *   - icmui (1 export): SetupColorMatchingW.
 */
#include "titania.h"
#include "ui.h"
#include <mutex>
#include <set>
#include <string.h>
#include <vector>

/* ================================================================== dciman32 (4 exports) */

namespace {
constexpr int DCI_FAIL_UNSUPPORTED_ = -4;
constexpr int DCI_FAIL_GENERIC_ = -1;
std::mutex dci_mu;
std::set<HDC> dci_providers;
} /* anonymous namespace */

static WINAPI BOOL tt_DllEntryPoint(HINSTANCE hinst, DWORD reason, void *reserved)
{
    (void)hinst; (void)reason; (void)reserved;
    return TRUE;
}

static WINAPI HDC tt_DCIOpenProvider(void)
{
    UI("gdi32", CreateDCA, HDC (WINAPI *)(const char *, const char *, const char *, const void *));
    if (!CreateDCA_) { tt_set_last_error(ERROR_NOT_SUPPORTED); return nullptr; }
    HDC hdc = CreateDCA_("DISPLAY", nullptr, nullptr, nullptr);
    if (hdc) {
        std::lock_guard<std::mutex> g(dci_mu);
        dci_providers.insert(hdc);
    }
    return hdc;
}

static WINAPI void tt_DCICloseProvider(HDC hdc)
{
    if (!hdc) return;
    bool owned = false;
    {
        std::lock_guard<std::mutex> g(dci_mu);
        owned = dci_providers.erase(hdc) > 0;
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
    LONG r = cb(&info, lparam);
    if (r <= 0) {
        if (pResult) *pResult = (DWORD)CPSUI_CANCEL_;
        return r < 0 ? r : CPSUI_CANCEL_;
    }

    PROPSHEETUI_INFO_HEADER_ hdr = {};
    hdr.cbSize = sizeof(hdr);
    hdr.hWndParent = hwnd;
    info.Reason = PROPSHEETUI_REASON_GET_INFO_HEADER_;
    cb(&info, (LPARAM)&hdr);

    SETRESULT_INFO_ sri = {};
    sri.cbSize = sizeof(sri);
    sri.hSetResult = (HANDLE)&ctx;
    sri.Result = ctx.result_set ? ctx.result : CPSUI_OK_;
    info.Reason = PROPSHEETUI_REASON_SET_RESULT_;
    cb(&info, (LPARAM)&sri);

    info.Reason = PROPSHEETUI_REASON_DESTROY_;
    cb(&info, TRUE);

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

/* ================================================================== magnification (2 exports) */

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
const WCHAR MAG_CLASS[] = { 'M','a','g','n','i','f','i','e','r', 0 };
std::mutex mag_mu;
int mag_refcount = 0;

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
} /* anonymous namespace */

static WINAPI BOOL tt_MagInitialize(void)
{
    std::lock_guard<std::mutex> g(mag_mu);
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
    std::lock_guard<std::mutex> g(mag_mu);
    if (mag_refcount <= 0) return FALSE;
    mag_refcount--;
    if (mag_refcount == 0) {
        UI("user32", UnregisterClassW, BOOL (WINAPI *)(const WCHAR *, HINSTANCE));
        if (UnregisterClassW_) UnregisterClassW_(MAG_CLASS, nullptr);
    }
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
        if (!tt_probe_write_range(buf, (size_t)cch * sizeof(WCHAR), &st)) return false;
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
    TT_X(DCICloseProvider),
    TT_X(DCICreatePrimary),
    TT_X(DCIOpenProvider),
    TT_X(DllEntryPoint))

TT_EXPORTS("compstui", compstui_mod,
    TT_X(CommonPropertySheetUIA),
    TT_X(CommonPropertySheetUIW),
    TT_X(GetCPSUIUserData),
    TT_X(SetCPSUIUserData))

TT_EXPORTS("magnification", magnification_mod,
    TT_X(MagInitialize),
    TT_X(MagUninitialize))

TT_EXPORTS("icmui", icmui_mod,
    TT_X(SetupColorMatchingW))
