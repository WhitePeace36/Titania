/*
 * UI satellite DLLs (11 exports):
 *   - dciman32 (4 exports): DCIOpenProvider, DCICloseProvider, DCICreatePrimary, DllEntryPoint.
 *   - compstui (4 exports): CommonPropertySheetUIA/W, GetCPSUIUserData, SetCPSUIUserData.
 *   - magnification (2 exports): MagInitialize, MagUninitialize.
 *   - icmui (1 export): SetupColorMatchingW.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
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
    tt::SysvScopedLock g(dci_mu);
    dci_providers.erase(hdc);
    __atomic_store_n(&dci_providers_live, dci_providers.empty() ? 0u : 1u, __ATOMIC_RELEASE);
}

static HINSTANCE g_dci_hinst = nullptr;

static WINAPI BOOL tt_DllEntryPoint(HINSTANCE hinst, DWORD reason, void *reserved)
{
    if (reason > 3u) return FALSE;
    if (reason == 1u /* DLL_PROCESS_ATTACH */) {
        tt::SysvScopedLock g(dci_mu);
        g_dci_hinst = hinst;
    } else if (reason == 0u /* DLL_PROCESS_DETACH */ && !reserved) {
        tt::SysvScopedLock g(dci_mu);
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
        bool tracked = false;
        {
            tt::SysvScopedLock g(dci_mu);
            if (dci_providers.count(hdc) || tt::try_alloc_probe(sizeof(HDC) + 64u)) {
                dci_providers.insert(hdc);
                __atomic_store_n(&dci_providers_live, 1u, __ATOMIC_RELEASE);
                tracked = true;
            }
        }
        if (!tracked) {
            UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
            if (DeleteDC_) DeleteDC_(hdc);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
    }
    return hdc;
}

static WINAPI void tt_DCICloseProvider(HDC hdc)
{
    if (!hdc) return;
    bool owned = false;
    {
        tt::SysvScopedLock g(dci_mu);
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
    if (info.BeginAccess) {
        if (!tt_code_callable((const void *)info.BeginAccess)) return DCI_FAIL_INVALIDSURFACE_;
        RECT *grc = (RECT *)tt_heap_alloc(sizeof(RECT), false);
        if (!grc) return DCI_FAIL_GENERIC_;
        *grc = { x, y, rx, ry };
        tt::UnwindUndo undo(grc, tt_heap_free);
        int ret;
        {
            tt::AppCall app;
            ret = info.BeginAccess(pdci, grc);
        }
        undo.end();
        tt_heap_free(grc);
        return ret;
    }
    return DCI_FAIL_UNSUPPORTED_;
}

static WINAPI void tt_DCIEndAccess(void *pdci)
{
    DCISURFACEINFO_ info = {};
    if (!read_dci_surface(pdci, info)) return;
    if (info.EndAccess && tt_code_callable((const void *)info.EndAccess)) {
        tt::AppCall app;
        info.EndAccess(pdci);
    }
}

static WINAPI void tt_DCIDestroy(void *pdci)
{
    DCISURFACEINFO_ info = {};
    if (!read_dci_surface(pdci, info)) return;
    if (info.DestroySurface && tt_code_callable((const void *)info.DestroySurface)) {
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
        if (!tt_code_callable((const void *)off.Draw)) return DCI_FAIL_INVALIDSURFACE_;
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
        if (!tt_code_callable((const void *)off.SetClipList)) return DCI_FAIL_INVALIDSURFACE_;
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
        if (!tt_code_callable((const void *)off.SetDestination)) return DCI_FAIL_INVALIDSURFACE_;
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
        if (!tt_code_callable((const void *)off.SetClipList)) return DCI_FAIL_INVALIDSURFACE_;
        int r;
        {
            tt::AppCall app;
            r = off.SetClipList(pdci, prd);
        }
        if (r < 0) return r;
    }
    if (off.SetDestination) {
        if (!tt_code_callable((const void *)off.SetDestination)) return DCI_FAIL_INVALIDSURFACE_;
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
    bool tracked = false;
    {
        tt::SysvScopedLock g(dci_mu);
        if (tt::try_alloc_probe(sizeof(WinWatchObj *) + 64u)) {
            dci_watches.insert(w);
            tracked = true;
        }
    }
    if (!tracked) { delete w; return nullptr; }
    return (HANDLE)w;
}

static WINAPI void tt_WinWatchClose(HANDLE hWW)
{
    if (!hWW) return;
    auto *w = (WinWatchObj *)hWW;
    bool owned = false;
    {
        tt::SysvScopedLock g(dci_mu);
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
        tt::SysvScopedLock g(dci_mu);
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
constexpr WORD PROPSHEETUI_REASON_BEFORE_INIT_ = 5;

constexpr LONG CPSUI_CANCEL_ = 0;
constexpr LONG CPSUI_OK_ = 1;
constexpr LONG ERR_CPSUI_GETLASTERROR_ = -1;
constexpr LONG ERR_CPSUI_NO_PROPSHEETPAGE_ = -8;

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
struct PSPINFO_ {
    WORD cbSize;
    WORD wReserved;
    HANDLE hComPropSheet;
    HANDLE hCPSUIPage;
    void *pfnComPropSheet;
};
struct PROPSHEETPAGE_cpsui {
    DWORD dwSize, dwFlags;
    HINSTANCE hInstance;
    const void *pszTemplate;
    HANDLE hIcon;
    const void *pszTitle;
    void *pfnDlgProc;
    LPARAM lParam;
    void *pfnCallback;
    UINT *pcRefParent;
    const void *pszHeaderTitle, *pszHeaderSubTitle;
    HANDLE hActCtx;
};
struct PROPSHEETHEADER_cpsui {
    DWORD dwSize, dwFlags;
    HWND hwndParent;
    HINSTANCE hInstance;
    HANDLE hIcon;
    const void *pszCaption;
    UINT nPages;
    const void *nStartPage;
    const void *ppsp;
    void *pfnCallback;
    HANDLE hbmWatermark;
    HANDLE hplWatermark;
    HANDLE hbmHeader;
};
constexpr size_t PSP_V1_SIZE_CPSUI = offsetof(PROPSHEETPAGE_cpsui, pszHeaderTitle);

struct CpsuiPageTrailer {
    DWORD orig_sz;
    void *orig_dlgproc;
};

typedef LONG (WINAPI *pfn_propsheetui_t)(PROPSHEETUI_INFO_ *, LPARAM);
typedef INT_PTR (WINAPI *cpsui_dlgproc_t)(HWND, UINT, WPARAM, LPARAM);

const WCHAR CPSUI_ORIG_DLGPROC_PROP[] = { 'C','P','S','U','I','_','O','r','i','g','D','l','g','P','r','o','c', 0 };
pthread_mutex_t cpsui_dlg_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<HWND, ULONG_PTR> cpsui_dlgs;
uint32_t cpsui_dlgs_live = 0;

void cpsui_dlg_register(HWND h)
{
    if (!h) return;
    tt::SysvScopedLock g(cpsui_dlg_mu);
    if (cpsui_dlgs.find(h) != cpsui_dlgs.end()) return;
    if (!tt::try_alloc_probe(sizeof(decltype(cpsui_dlgs)::value_type) + 64u)) return;
    cpsui_dlgs.emplace(h, 0);
    __atomic_store_n(&cpsui_dlgs_live, 1u, __ATOMIC_RELEASE);
}
void cpsui_dlg_unregister(HWND h)
{
    if (!h || !__atomic_load_n(&cpsui_dlgs_live, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock g(cpsui_dlg_mu);
    cpsui_dlgs.erase(h);
    __atomic_store_n(&cpsui_dlgs_live, cpsui_dlgs.empty() ? 0u : 1u, __ATOMIC_RELEASE);
}

WINAPI INT_PTR cpsui_page_dlgproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    UI("user32", SetPropW, BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE));
    UI("user32", RemovePropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    if (msg == 0x0110 /* WM_INITDIALOG */ && lp) {
        DWORD total_sz = 0;
        if (!tt_mem_readable((const void *)lp, sizeof(DWORD))) return FALSE;
        memcpy(&total_sz, (const void *)lp, sizeof(total_sz));
        constexpr size_t extra = sizeof(PSPINFO_) + sizeof(CpsuiPageTrailer);
        if ((size_t)total_sz < PSP_V1_SIZE_CPSUI + extra) return FALSE;
        if (!tt_mem_readable((const void *)lp, total_sz)) return FALSE;
        CpsuiPageTrailer tr = {};
        memcpy(&tr, (const BYTE *)lp + total_sz - sizeof(tr), sizeof(tr));
        if (tr.orig_sz != total_sz - extra) return FALSE;
        cpsui_dlg_register(hwnd);
        if (!tt_code_callable(tr.orig_dlgproc)) return FALSE;
        if (SetPropW_) SetPropW_(hwnd, CPSUI_ORIG_DLGPROC_PROP, (HANDLE)tr.orig_dlgproc);
        size_t view_sz = (size_t)tr.orig_sz + sizeof(PSPINFO_);
        BYTE *view = (BYTE *)tt_heap_alloc(view_sz, false);
        if (!view) return FALSE;
        memcpy(view, (const void *)lp, view_sz);
        auto *psp = (PROPSHEETPAGE_cpsui *)view;
        psp->dwSize = tr.orig_sz;
        psp->pfnDlgProc = tr.orig_dlgproc;
        tt::UnwindUndo undo(view, tt_heap_free);
        INT_PTR ret;
        {
            tt::AppCall app;
            ret = ((cpsui_dlgproc_t)tr.orig_dlgproc)(hwnd, msg, wp, (LPARAM)view);
        }
        undo.end();
        tt_heap_free(view);
        return ret;
    }
    void *orig = GetPropW_ ? (void *)GetPropW_(hwnd, CPSUI_ORIG_DLGPROC_PROP) : nullptr;
    if (msg == 0x0082 /* WM_NCDESTROY */ && RemovePropW_) RemovePropW_(hwnd, CPSUI_ORIG_DLGPROC_PROP);
    INT_PTR ret = FALSE;
    if (tt_code_callable(orig)) {
        tt::AppCall app;
        ret = ((cpsui_dlgproc_t)orig)(hwnd, msg, wp, lp);
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) cpsui_dlg_unregister(hwnd);
    return ret;
}
TT_IMAGE_PROCS("user32", dlgproc_cpsui_u32, (void *)cpsui_page_dlgproc)
TT_IMAGE_PROCS("compstui", dlgproc_cpsui, (void *)cpsui_page_dlgproc)

constexpr uint32_t CPSUI_NODE_MAGIC_ = 0x43505355u; /* "CPSU" */
constexpr int CPSUI_MAX_INIT_DEPTH_ = 64;

struct cpsui_ctx;
struct cpsui_node {
    uint32_t magic = CPSUI_NODE_MAGIC_;
    cpsui_ctx *ctx = nullptr;
    pfn_propsheetui_t cb = nullptr;
    PROPSHEETUI_INFO_ *info = nullptr;
    ~cpsui_node() { if (info) tt_heap_free(info); tt::kill_magic(magic); }
};

struct cpsui_ctx {
    cpsui_node *root = nullptr;
    std::vector<std::unique_ptr<cpsui_node>> children;
    std::vector<HANDLE> hpages;
    std::vector<HANDLE> page_ids;
    uintptr_t next_id = 1;
    int init_depth = 0;
    DWORD result = 0;
    bool result_set = false;
};

void cpsui_destroy_pages_from(cpsui_ctx *ctx, size_t start_idx)
{
    if (!ctx || start_idx >= ctx->hpages.size()) return;
    UI("comctl32", DestroyPropertySheetPage, BOOL (WINAPI *)(HANDLE));
    if (DestroyPropertySheetPage_) {
        for (size_t i = start_idx; i < ctx->hpages.size(); i++) {
            HANDLE hp = ctx->hpages[i];
            ctx->hpages[i] = nullptr;
            if (hp) DestroyPropertySheetPage_(hp);
        }
    }
    ctx->hpages.resize(start_idx);
    if (ctx->page_ids.size() > start_idx) ctx->page_ids.resize(start_idx);
}

void cpsui_write_result(DWORD *pResult, DWORD val)
{
    if (!pResult) return;
    NTSTATUS st = 0;
    if (tt_probe_write_range(pResult, sizeof(DWORD), &st))
        (void)tt_poke(pResult, val);
}

WINAPI LONG_PTR cpsui_com_proc(HANDLE hComPropSheet, UINT func, LPARAM lp1, LPARAM lp2)
{
    cpsui_node *node = (cpsui_node *)hComPropSheet;
    if (!node || !tt_mem_readable(node, sizeof(*node)) || node->magic != CPSUI_NODE_MAGIC_ || !node->ctx)
        return 0;
    cpsui_ctx *ctx = node->ctx;
    switch (func) {
    case CPSFUNC_ADD_HPROPSHEETPAGE_: {
        if (!lp1) return 0;
        HANDLE hp = (HANDLE)lp1;
        ctx->hpages.push_back(hp);
        ctx->page_ids.push_back(hp);
        return (LONG_PTR)hp;
    }
    case CPSFUNC_ADD_PROPSHEETPAGEW_:
    case CPSFUNC_ADD_PROPSHEETPAGEA_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(DWORD))) return 0;
        DWORD orig_sz = 0;
        memcpy(&orig_sz, (const void *)lp1, sizeof(orig_sz));
        constexpr size_t extra = sizeof(PSPINFO_) + sizeof(CpsuiPageTrailer);
        size_t total_sz = 0;
        if (orig_sz < PSP_V1_SIZE_CPSUI || !tt::checked_add((size_t)orig_sz, extra, &total_sz) ||
            total_sz > UINT32_MAX || !tt_mem_readable((const void *)lp1, orig_sz))
            return 0;
        std::unique_ptr<BYTE, decltype(&free)> buf((BYTE *)calloc(1, total_sz), free);
        if (!buf) return 0;
        HANDLE page_id = (HANDLE)(ctx->next_id++);
        memcpy(buf.get(), (const void *)lp1, orig_sz);
        auto *psp = (PROPSHEETPAGE_cpsui *)buf.get();
        void *orig_dlgproc = psp->pfnDlgProc;
        psp->dwSize = (DWORD)total_sz;
        psp->pfnDlgProc = (void *)cpsui_page_dlgproc;
        PSPINFO_ pi = {};
        pi.cbSize = sizeof(PSPINFO_);
        pi.wReserved = 0;
        pi.hComPropSheet = hComPropSheet;
        pi.hCPSUIPage = page_id;
        pi.pfnComPropSheet = (void *)cpsui_com_proc;
        memcpy(buf.get() + orig_sz, &pi, sizeof(pi));
        CpsuiPageTrailer tr = { orig_sz, orig_dlgproc };
        memcpy(buf.get() + orig_sz + sizeof(pi), &tr, sizeof(tr));
        HANDLE hp = nullptr;
        if (func == CPSFUNC_ADD_PROPSHEETPAGEW_) {
            UI("comctl32", CreatePropertySheetPageW, HANDLE (WINAPI *)(const void *));
            if (CreatePropertySheetPageW_) hp = CreatePropertySheetPageW_(buf.get());
        } else {
            UI("comctl32", CreatePropertySheetPageA, HANDLE (WINAPI *)(const void *));
            if (CreatePropertySheetPageA_) hp = CreatePropertySheetPageA_(buf.get());
        }
        if (!hp) return 0;
        ctx->hpages.push_back(hp);
        ctx->page_ids.push_back(page_id);
        return (LONG_PTR)page_id;
    }
    case CPSFUNC_ADD_PFNPROPSHEETUIW_:
    case CPSFUNC_ADD_PFNPROPSHEETUIA_: {
        if (!lp1 || !tt_code_callable((const void *)lp1) || ctx->init_depth >= CPSUI_MAX_INIT_DEPTH_) return 0;
        struct AddGuard {
            cpsui_ctx *ctx;
            cpsui_node *child;
            std::unique_ptr<cpsui_node> cur_destroy;
            size_t pages_before, ids_before, children_before;
            bool depth_inc;
        };
        auto *ag = new (std::nothrow) AddGuard{ ctx, nullptr, nullptr, ctx->hpages.size(), ctx->page_ids.size(), ctx->children.size(), false };
        if (!ag) return 0;
        auto *child = new (std::nothrow) cpsui_node();
        if (!child) { delete ag; return 0; }
        child->info = (PROPSHEETUI_INFO_ *)tt_heap_alloc(sizeof(PROPSHEETUI_INFO_), true);
        if (!child->info) { delete child; delete ag; return 0; }
        ag->child = child;
        child->ctx = ctx;
        child->cb = (pfn_propsheetui_t)lp1;
        child->info->cbSize = sizeof(PROPSHEETUI_INFO_);
        child->info->Version = PROPSHEETUI_INFO_VERSION_;
        child->info->Flags = (func == CPSFUNC_ADD_PFNPROPSHEETUIW_) ? PSUIINFO_UNICODE_ : 0;
        child->info->Reason = PROPSHEETUI_REASON_INIT_;
        child->info->hComPropSheet = (HANDLE)child;
        child->info->pfnComPropSheet = (void *)cpsui_com_proc;
        child->info->lParamInit = lp2;
        tt::UnwindUndo undo(ag, [](void *p) {
            auto *g = static_cast<AddGuard *>(p);
            if (g->depth_inc && g->ctx->init_depth > 0) g->ctx->init_depth--;
            while (g->ctx->children.size() > g->children_before) g->ctx->children.pop_back();
            cpsui_destroy_pages_from(g->ctx, g->pages_before);
            if (g->ctx->page_ids.size() > g->ids_before) g->ctx->page_ids.resize(g->ids_before);
            delete g->child;
            delete g;
        });
        ctx->init_depth++;
        ag->depth_inc = true;
        LONG r;
        { tt::AppCall app; r = child->cb(child->info, lp2); }
        ctx->init_depth--;
        ag->depth_inc = false;
        if (r <= 0) {
            while (ctx->children.size() > ag->children_before) {
                ag->cur_destroy = std::move(ctx->children.back());
                ctx->children.pop_back();
                if (ag->cur_destroy && ag->cur_destroy->cb && ag->cur_destroy->info) {
                    ag->cur_destroy->info->Reason = PROPSHEETUI_REASON_DESTROY_;
                    tt::AppCall app;
                    ag->cur_destroy->cb(ag->cur_destroy->info, FALSE);
                }
                ag->cur_destroy.reset();
            }
            child->info->Reason = PROPSHEETUI_REASON_DESTROY_;
            { tt::AppCall app; child->cb(child->info, FALSE); }
            cpsui_destroy_pages_from(ctx, ag->pages_before);
            if (ctx->page_ids.size() > ag->ids_before) ctx->page_ids.resize(ag->ids_before);
            undo.end();
            delete child;
            delete ag;
            return 0;
        }
        ag->child = nullptr;
        undo.end();
        delete ag;
        ctx->children.emplace_back(child);
        return (LONG_PTR)child;
    }
    case CPSFUNC_ADD_PCOMPROPSHEETUIW_:
    case CPSFUNC_ADD_PCOMPROPSHEETUIA_:
    case CPSFUNC_INSERT_PSUIPAGEA_:
    case CPSFUNC_INSERT_PSUIPAGEW_: {
        HANDLE h = (HANDLE)(ctx->next_id++);
        ctx->page_ids.push_back(h);
        (void)lp1; (void)lp2;
        return (LONG_PTR)h;
    }
    case CPSFUNC_DELETE_HCOMPROPSHEET_:
        return 1;
    case CPSFUNC_SET_HSTARTPAGE_:
        return 1;
    case CPSFUNC_GET_PAGECOUNT_:
        return (LONG_PTR)ctx->page_ids.size();
    case CPSFUNC_SET_RESULT_: {
        ctx->result = (DWORD)lp2;
        ctx->result_set = true;
        if (ctx->root && ctx->root->cb && ctx->root->info) {
            SETRESULT_INFO_ *sri = (SETRESULT_INFO_ *)tt_heap_alloc(sizeof(SETRESULT_INFO_), true);
            if (!sri) return 0;
            sri->cbSize = sizeof(*sri);
            sri->hSetResult = (HANDLE)lp1;
            sri->Result = lp2;
            tt::UnwindUndo sri_undo(sri, tt_heap_free);
            ctx->root->info->Reason = PROPSHEETUI_REASON_SET_RESULT_;
            {
                tt::AppCall app;
                ctx->root->cb(ctx->root->info, (LPARAM)sri);
            }
            sri_undo.end();
            tt_heap_free(sri);
        }
        return 1;
    }
    case CPSFUNC_GET_HPSUIPAGES_: {
        if (!lp1) return (LONG_PTR)ctx->page_ids.size();
        if (lp2 <= 0) return 0;
        size_t n = (size_t)lp2 < ctx->page_ids.size() ? (size_t)lp2 : ctx->page_ids.size();
        NTSTATUS st = 0;
        if (n && !tt_probe_write_range((void *)lp1, n * sizeof(HANDLE), &st)) return 0;
        if (n) memcpy((void *)lp1, ctx->page_ids.data(), n * sizeof(HANDLE));
        return (LONG_PTR)n;
    }
    default:
        return 0;
    }
}

LONG common_propsheet_ui_impl(HWND hwnd, void *cb_ptr, LPARAM lparam, DWORD *pResult, bool wide)
{
    if (!cb_ptr) {
        tt_set_last_error(ERROR_SUCCESS);
        return ERR_CPSUI_GETLASTERROR_;
    }
    if (!tt_code_callable(cb_ptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERR_CPSUI_GETLASTERROR_;
    }
    NTSTATUS st = 0;
    if (pResult && !tt_probe_write_range(pResult, sizeof(DWORD), &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERR_CPSUI_GETLASTERROR_;
    }

    struct CpsuiRunState {
        cpsui_ctx ctx;
        cpsui_node root;
        std::unique_ptr<cpsui_node> cur_destroy;
        bool sheet_invoked = false;
    };
    auto *rs = new (std::nothrow) CpsuiRunState();
    if (!rs) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ERR_CPSUI_GETLASTERROR_;
    }
    rs->root.info = (PROPSHEETUI_INFO_ *)tt_heap_alloc(sizeof(PROPSHEETUI_INFO_), true);
    if (!rs->root.info) {
        delete rs;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ERR_CPSUI_GETLASTERROR_;
    }
    cpsui_ctx &ctx = rs->ctx;
    cpsui_node &root = rs->root;
    root.ctx = &ctx;
    root.cb = (pfn_propsheetui_t)cb_ptr;
    ctx.root = &root;

    tt::UnwindUndo undo(rs, [](void *p) {
        auto *s = static_cast<CpsuiRunState *>(p);
        if (!s->sheet_invoked) cpsui_destroy_pages_from(&s->ctx, 0);
        delete s;
    });
    auto finish = [&](LONG ret) -> LONG {
        undo.end();
        delete rs;
        return ret;
    };

    auto destroy_all = [&](BOOL ok_flag) {
        while (!ctx.children.empty()) {
            rs->cur_destroy = std::move(ctx.children.back());
            ctx.children.pop_back();
            if (rs->cur_destroy && rs->cur_destroy->cb && rs->cur_destroy->info) {
                rs->cur_destroy->info->Reason = PROPSHEETUI_REASON_DESTROY_;
                tt::AppCall app;
                rs->cur_destroy->cb(rs->cur_destroy->info, ok_flag);
            }
            rs->cur_destroy.reset();
        }
        root.info->Reason = PROPSHEETUI_REASON_DESTROY_;
        { tt::AppCall app; root.cb(root.info, ok_flag); }
    };

    /* PROPSHEETUI_REASON_BEFORE_INIT: Windows passes zeroed Version/Flags/hComPropSheet/pfnComPropSheet */
    *root.info = {};
    root.info->cbSize = sizeof(PROPSHEETUI_INFO_);
    root.info->Reason = PROPSHEETUI_REASON_BEFORE_INIT_;
    root.info->lParamInit = lparam;
    LONG r;
    { tt::AppCall app; r = root.cb(root.info, lparam); }
    if (r <= 0) {
        cpsui_write_result(pResult, 0);
        return finish(r < 0 ? r : CPSUI_CANCEL_);
    }

    root.info->Version = PROPSHEETUI_INFO_VERSION_;
    root.info->Flags = wide ? PSUIINFO_UNICODE_ : 0;
    root.info->hComPropSheet = (HANDLE)&root;
    root.info->pfnComPropSheet = (void *)cpsui_com_proc;
    root.info->Reason = PROPSHEETUI_REASON_INIT_;
    { tt::AppCall app; r = root.cb(root.info, lparam); }
    if (r <= 0) {
        destroy_all(FALSE);
        cpsui_destroy_pages_from(&ctx, 0);
        cpsui_write_result(pResult, 0);
        return finish(r < 0 ? r : CPSUI_CANCEL_);
    }

    PROPSHEETUI_INFO_HEADER_ *ghdr = (PROPSHEETUI_INFO_HEADER_ *)tt_heap_alloc(sizeof(PROPSHEETUI_INFO_HEADER_), true);
    if (!ghdr) {
        destroy_all(FALSE);
        cpsui_destroy_pages_from(&ctx, 0);
        cpsui_write_result(pResult, 0);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return finish(ERR_CPSUI_GETLASTERROR_);
    }
    ghdr->cbSize = sizeof(*ghdr);
    ghdr->hWndParent = hwnd;
    tt::UnwindUndo hdr_undo(ghdr, tt_heap_free);
    root.info->Reason = PROPSHEETUI_REASON_GET_INFO_HEADER_;
    { tt::AppCall app; r = root.cb(root.info, (LPARAM)ghdr); }
    PROPSHEETUI_INFO_HEADER_ hdr = *ghdr;
    hdr_undo.end();
    tt_heap_free(ghdr);
    if (r <= 0) {
        destroy_all(FALSE);
        cpsui_destroy_pages_from(&ctx, 0);
        cpsui_write_result(pResult, 0);
        return finish(r < 0 ? r : CPSUI_CANCEL_);
    }

    if (ctx.hpages.empty()) {
        destroy_all(FALSE);
        cpsui_write_result(pResult, 0);
        return finish(ERR_CPSUI_NO_PROPSHEETPAGE_);
    }

    PROPSHEETHEADER_cpsui psh = {};
    psh.dwSize = sizeof(psh);
    psh.hwndParent = hdr.hWndParent;
    psh.hInstance = hdr.hInst;
    psh.hIcon = (HANDLE)hdr.IconID;
    psh.pszCaption = hdr.pTitle;
    psh.nPages = (UINT)ctx.hpages.size();
    psh.ppsp = ctx.hpages.data();

    INT_PTR ps_ret = -1;
    if (wide) {
        UI("comctl32", PropertySheetW, INT_PTR (WINAPI *)(const void *));
        if (PropertySheetW_) { rs->sheet_invoked = true; ps_ret = PropertySheetW_(&psh); }
    } else {
        UI("comctl32", PropertySheetA, INT_PTR (WINAPI *)(const void *));
        if (PropertySheetA_) { rs->sheet_invoked = true; ps_ret = PropertySheetA_(&psh); }
    }
    if (!rs->sheet_invoked) cpsui_destroy_pages_from(&ctx, 0);

    destroy_all(ps_ret >= 0 ? TRUE : FALSE);
    DWORD final_res = ctx.result_set ? ctx.result : (DWORD)root.info->Result;
    cpsui_write_result(pResult, final_res);
    return finish(ps_ret < 0 ? ERR_CPSUI_GETLASTERROR_ : (LONG)ps_ret);
}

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
    if (!hDlg || !__atomic_load_n(&cpsui_dlgs_live, __ATOMIC_ACQUIRE)) return 0;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    if (!IsWindow_ || !IsWindow_(hDlg)) return 0;
    tt::ScopedLock g(cpsui_dlg_mu);
    auto it = cpsui_dlgs.find(hDlg);
    return it != cpsui_dlgs.end() ? it->second : 0;
}
static WINAPI BOOL tt_SetCPSUIUserData(HWND hDlg, ULONG_PTR userData)
{
    if (!hDlg || !__atomic_load_n(&cpsui_dlgs_live, __ATOMIC_ACQUIRE)) return FALSE;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    if (!IsWindow_ || !IsWindow_(hDlg)) return FALSE;
    tt::ScopedLock g(cpsui_dlg_mu);
    auto it = cpsui_dlgs.find(hDlg);
    if (it == cpsui_dlgs.end()) return FALSE;
    it->second = userData;
    return TRUE;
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
pthread_mutex_t mag_reg_mu = PTHREAD_MUTEX_INITIALIZER; /* ordered outside user32 and mag_mu */
pthread_mutex_t mag_mu = PTHREAD_MUTEX_INITIALIZER;
int mag_refcount = 0;
std::map<HWND, MagWindowState> mag_windows;
uint32_t mag_windows_live = 0;

MagWindowState *mag_get_or_create_locked(HWND hwnd)
{
    auto it = mag_windows.find(hwnd);
    if (it != mag_windows.end()) return &it->second;
    if (!tt::try_alloc_probe(sizeof(decltype(mag_windows)::value_type) + 64u)) return nullptr;
    auto ins = mag_windows.emplace(hwnd, MagWindowState{});
    __atomic_store_n(&mag_windows_live, 1u, __ATOMIC_RELEASE);
    return &ins.first->second;
}

extern "C" void tt_ui_satellites_window_destroyed(HWND h)
{
    cpsui_dlg_unregister(h);
    if (!h || !__atomic_load_n(&mag_windows_live, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock g(mag_mu);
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
    tt::SysvScopedLock rg(mag_reg_mu);
    {
        tt::SysvScopedLock g(mag_mu);
        if (mag_refcount > 0) { mag_refcount++; return TRUE; }
    }
    UI("user32", RegisterClassExW, WORD (WINAPI *)(const WNDCLASSEXW_mag *));
    if (!RegisterClassExW_) return FALSE;
    WNDCLASSEXW_mag wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = 0x0003 /* CS_HREDRAW | CS_VREDRAW */;
    wc.lpfnWndProc = (void *)mag_wndproc;
    wc.lpszClassName = MAG_CLASS;
    WORD atom = RegisterClassExW_(&wc);
    if (!atom && tt_get_last_error() != ERROR_CLASS_ALREADY_EXISTS) return FALSE;
    tt::SysvScopedLock g(mag_mu);
    mag_refcount++;
    return TRUE;
}

static WINAPI BOOL tt_MagUninitialize(void)
{
    tt::SysvScopedLock rg(mag_reg_mu);
    bool need_unreg = false;
    {
        tt::SysvScopedLock g(mag_mu);
        if (mag_refcount <= 0) return FALSE;
        mag_refcount--;
        if (mag_refcount == 0) {
            mag_windows.clear();
            __atomic_store_n(&mag_windows_live, 0u, __ATOMIC_RELEASE);
            need_unreg = true;
        }
    }
    if (need_unreg) {
        UI("user32", UnregisterClassW, BOOL (WINAPI *)(const WCHAR *, HINSTANCE));
        if (UnregisterClassW_) UnregisterClassW_(MAG_CLASS, nullptr);
    }
    return TRUE;
}

static WINAPI BOOL tt_MagSetWindowSource(HWND hwnd, RECT rect)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::SysvScopedLock g(mag_mu);
    MagWindowState *ws = mag_get_or_create_locked(hwnd);
    if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ws->source = rect;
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
    RECT out = { 0, 0, 0, 0 };
    {
        tt::SysvScopedLock g(mag_mu);
        auto it = mag_windows.find(hwnd);
        if (it != mag_windows.end()) out = it->second.source;
    }
    if (!tt_poke_copy(pRect, &out, sizeof(out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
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
    MAGTRANSFORM_ xf = {};
    if (!tt_peek_copy(&xf, pTransform, sizeof(xf))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock g(mag_mu);
    MagWindowState *ws = mag_get_or_create_locked(hwnd);
    if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ws->xform = xf;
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
    MAGTRANSFORM_ out = mag_identity_xform();
    {
        tt::SysvScopedLock g(mag_mu);
        auto it = mag_windows.find(hwnd);
        if (it != mag_windows.end()) out = it->second.xform;
    }
    if (!tt_poke_copy(pTransform, &out, sizeof(out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_MagSetWindowFilterList(HWND hwnd, DWORD dwFilterMode, int count, HWND *pHWND)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (dwFilterMode > 1 || count < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = 0;
    std::vector<HWND> list;
    if (count > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)count, sizeof(HWND), &bytes) ||
            !pHWND || !tt_probe_read_range(pHWND, bytes, &st)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt::try_vec_grow(list, (size_t)count)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        list.resize((size_t)count);
        if (!tt_peek_copy(list.data(), pHWND, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    tt::SysvScopedLock g(mag_mu);
    MagWindowState *ws = mag_get_or_create_locked(hwnd);
    if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ws->filter_mode = dwFilterMode;
    ws->filter_hwnds = std::move(list);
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
    int total = 0;
    std::vector<HWND> list;
    {
        tt::SysvScopedLock g(mag_mu);
        auto it = mag_windows.find(hwnd);
        if (it != mag_windows.end()) {
            mode = it->second.filter_mode;
            total = (int)it->second.filter_hwnds.size();
            if (count > 0 && total > 0) {
                size_t copy_n = (size_t)(count < total ? count : total);
                if (!tt::try_vec_grow(list, copy_n)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return -1;
                }
                list.assign(it->second.filter_hwnds.begin(), it->second.filter_hwnds.begin() + (ptrdiff_t)copy_n);
            }
        }
    }
    if (pdwFilterMode && !tt_poke_copy(pdwFilterMode, &mode, sizeof(mode))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    if (count == 0) return total;
    int n = (int)list.size();
    if (n > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)n, sizeof(HWND), &bytes) ||
            !tt_probe_write_range(pHWND, bytes, &st) ||
            !tt_poke_copy(pHWND, list.data(), bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return -1;
        }
    }
    return n;
}

static WINAPI BOOL tt_MagSetColorEffect(HWND hwnd, MAGCOLOREFFECT_ *pEffect)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    NTSTATUS st = 0;
    MAGCOLOREFFECT_ eff = mag_identity_color();
    if (pEffect) {
        if (!tt_probe_read_range(pEffect, sizeof(MAGCOLOREFFECT_), &st) ||
            !tt_peek_copy(&eff, pEffect, sizeof(eff))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    tt::SysvScopedLock g(mag_mu);
    MagWindowState *ws = mag_get_or_create_locked(hwnd);
    if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ws->color = eff;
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
    MAGCOLOREFFECT_ out = mag_identity_color();
    {
        tt::SysvScopedLock g(mag_mu);
        auto it = mag_windows.find(hwnd);
        if (it != mag_windows.end()) out = it->second.color;
    }
    if (!tt_poke_copy(pEffect, &out, sizeof(out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_MagSetImageScalingCallback(HWND hwnd, void *callback)
{
    if (!mag_valid_hwnd(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::SysvScopedLock g(mag_mu);
    MagWindowState *ws = mag_get_or_create_locked(hwnd);
    if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ws->scaling_cb = callback;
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
    float lvl;
    int xo, yo;
    {
        tt::SysvScopedLock g(mag_mu);
        lvl = mag_fs_level;
        xo = mag_fs_xoff;
        yo = mag_fs_yoff;
    }
    if (!tt_poke_copy(pMagLevel, &lvl, sizeof(lvl)) ||
        !tt_poke_copy(pxOffset, &xo, sizeof(xo)) ||
        !tt_poke_copy(pyOffset, &yo, sizeof(yo))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_MagSetFullscreenColorEffect(MAGCOLOREFFECT_ *pEffect)
{
    NTSTATUS st = 0;
    MAGCOLOREFFECT_ eff = mag_identity_color();
    if (pEffect) {
        if (!tt_probe_read_range(pEffect, sizeof(MAGCOLOREFFECT_), &st) ||
            !tt_peek_copy(&eff, pEffect, sizeof(eff))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    tt::SysvScopedLock g(mag_mu);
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
    MAGCOLOREFFECT_ out;
    {
        tt::SysvScopedLock g(mag_mu);
        out = mag_fs_color;
    }
    if (!tt_poke_copy(pEffect, &out, sizeof(out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_MagSetInputTransform(BOOL fEnabled, const RECT *pRectSource, const RECT *pRectDest)
{
    NTSTATUS st = 0;
    RECT src = {}, dst = {};
    if (fEnabled) {
        if (!pRectSource || !pRectDest ||
            !tt_probe_read_range(pRectSource, sizeof(RECT), &st) ||
            !tt_probe_read_range(pRectDest, sizeof(RECT), &st) ||
            !tt_peek_copy(&src, pRectSource, sizeof(src)) ||
            !tt_peek_copy(&dst, pRectDest, sizeof(dst))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    tt::SysvScopedLock g(mag_mu);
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
    BOOL en;
    RECT src, dst;
    {
        tt::SysvScopedLock g(mag_mu);
        en = mag_input_enabled;
        src = mag_input_src;
        dst = mag_input_dst;
    }
    if (!tt_poke_copy(pfEnabled, &en, sizeof(en)) ||
        !tt_poke_copy(pRectSource, &src, sizeof(src)) ||
        !tt_poke_copy(pRectDest, &dst, sizeof(dst))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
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
    tt::SysvScopedLock g(mag_mu);
    MagWindowState *ws = mag_get_or_create_locked(hwnd);
    if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ws->bitmap_smoothing = useSmoothing != FALSE;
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
    COLORMATCHSETUPW_ cms = {};
    if (!tt_probe_peek_copy(&cms, pcms_p, sizeof(cms))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cms.dwSize != sizeof(COLORMATCHSETUPW_) || cms.dwVersion != COLOR_MATCH_VERSION_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    void *apply_cb = ((cms.dwFlags & CMS_USEAPPLYCALLBACK_) && cms.lpfnApplyCallback)
                     ? cms.lpfnApplyCallback : nullptr;
    LPARAM apply_lparam = cms.lParamApplyCallback;
    if (apply_cb && !tt_code_callable(apply_cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static const char16_t srgb[] = u"sRGB Color Space Profile.icm";
    constexpr size_t srgb_len = sizeof(srgb) / sizeof(srgb[0]);
    struct ProfOut { WCHAR *buf; DWORD cch; bool fill; WCHAR saved[srgb_len]; };
    ProfOut profs[3] = {
        { cms.pMonitorProfile, cms.ccMonitorProfile, false, {} },
        { cms.pPrinterProfile, cms.ccPrinterProfile, false, {} },
        { cms.pTargetProfile,  cms.ccTargetProfile,  false, {} },
    };
    for (auto &p : profs) {
        if (!p.buf || !p.cch) continue;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)p.cch, sizeof(WCHAR), &bytes) ||
            !tt_probe_write_range(p.buf, bytes, &st)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (p.cch >= srgb_len) {
            WCHAR first = 0;
            if (!tt_probe_peek_copy(&first, p.buf, sizeof(first))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            if (first == 0) {
                if (!tt_probe_peek_copy(p.saved, p.buf, sizeof(srgb))) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return FALSE;
                }
                p.fill = true;
            }
        }
    }
    for (size_t i = 0; i < 3; i++) {
        if (profs[i].fill && !tt_probe_poke_copy(profs[i].buf, srgb, sizeof(srgb))) {
            while (i-- > 0) {
                if (profs[i].fill) (void)tt_probe_poke_copy(profs[i].buf, profs[i].saved, sizeof(srgb));
            }
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (apply_cb) {
        typedef BOOL (WINAPI *apply_cb_t)(COLORMATCHSETUPW_ *, LPARAM);
        tt::AppCall ac;
        ((apply_cb_t)apply_cb)((COLORMATCHSETUPW_ *)pcms_p, apply_lparam);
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
